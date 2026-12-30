use std::sync::{Arc, Mutex};

use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use super::fetched::{Clock, FetchPolicy, Fetched, lock};
use super::keys::{Algorithm, Key};
use super::{Audience, OpenIdProvider};

/// A key of a JWK Set, with the algorithms it verifies - set from the JWK Set and
/// the allowlist, never from a token.
pub(super) struct JwksKey {
    pub kid: String,
    pub key: Key,
    pub algorithms: Vec<Algorithm>,
}

#[derive(Deserialize)]
struct OpenIdConfiguration {
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    jwks_uri: String,
}

struct Location {
    jwks_uri: String,
    /// Routes tokens here. `None` for a lone JWK Set configured without issuer:
    /// every token is. `None` for a discovery source until its document is read:
    /// none is.
    issuers: Option<Vec<String>>,
}

/// A JWK Set, the issuer its keys vouch for, and the audience and bypass that
/// apply to their tokens.
pub(super) struct Source {
    pub keys: Arc<Fetched<Vec<JwksKey>>>,
    discovery: Option<Arc<Fetched<OpenIdConfiguration>>>,
    pub audience: Audience,
    bypass: Vec<Regex>,
    /// Names the source in [`NotReady`](super::NotReady).
    pub label: String,
    pub readiness: bool,
    location: Arc<Mutex<Location>>,
}

/// What every source fetches with.
#[derive(Clone)]
pub(super) struct Fetcher {
    pub client: reqwest::Client,
    pub policy: FetchPolicy,
    pub clock: Clock,
    pub algorithms: Option<Vec<Algorithm>>,
}

impl Source {
    pub fn new(
        fetcher: &Fetcher,
        provider: OpenIdProvider,
        issuers: Option<Vec<String>>,
        audience: Audience,
    ) -> Self {
        let label = provider
            .uri
            .clone()
            .or(provider.jwks_uri.clone())
            .unwrap_or_default();
        let location = Arc::new(Mutex::new(Location {
            jwks_uri: provider.jwks_uri.clone().unwrap_or_default(),
            issuers,
        }));
        let token_file = provider.bearer_token_file;
        let uri = {
            let location = Arc::clone(&location);
            move || lock(&location).jwks_uri.clone()
        };
        let keys = {
            let (fetcher, token_file, uri) = (fetcher.clone(), token_file.clone(), uri.clone());
            move || -> super::fetched::Loading<Vec<JwksKey>> {
                let (fetcher, token_file, uri) = (fetcher.clone(), token_file.clone(), uri());
                Box::pin(async move {
                    let body = fetcher.fetch(&uri, token_file.as_deref()).await?;
                    parse_jwks(&body, fetcher.algorithms.as_deref())
                })
            }
        };
        let discovery = match (provider.jwks_uri, provider.uri) {
            (None, Some(uri)) => {
                let uri = openid_configuration_url(&uri);
                let load = {
                    let (fetcher, uri) = (fetcher.clone(), uri.clone());
                    move || -> super::fetched::Loading<OpenIdConfiguration> {
                        let (fetcher, token_file) = (fetcher.clone(), token_file.clone());
                        let uri = uri.clone();
                        Box::pin(async move {
                            let body = fetcher.fetch(&uri, token_file.as_deref()).await?;
                            serde_json::from_slice(&body)
                                .ok()
                                .filter(|c: &OpenIdConfiguration| {
                                    !c.issuer.is_empty() && !c.jwks_uri.is_empty()
                                })
                                .ok_or(r#"no "issuer" or "jwks_uri" in the response"#.to_owned())
                        })
                    }
                };
                let failure = move || format!("OpenID configuration fetch failed ({uri})");
                Some(Fetched::new(
                    fetcher.policy,
                    fetcher.clock.clone(),
                    load,
                    failure,
                ))
            }
            _ => None,
        };
        Self {
            keys: Fetched::new(fetcher.policy, fetcher.clock.clone(), keys, move || {
                format!("JWKS fetch failed ({})", uri())
            }),
            discovery,
            audience,
            bypass: provider.bypass.iter().map(|p| subject_pattern(p)).collect(),
            label,
            readiness: !provider.skip_readiness,
            location,
        }
    }

    /// Brings the issuer and the JWK Set URL up to date from the discovery
    /// document; nothing to do when they are configured.
    pub async fn discover(&self) {
        let Some(discovery) = &self.discovery else {
            return;
        };
        let (Some(configuration), _) = discovery.get(false).await else {
            return;
        };
        let changed = {
            let mut location = lock(&self.location);
            let changed = location.jwks_uri != configuration.jwks_uri;
            location.jwks_uri.clone_from(&configuration.jwks_uri);
            location.issuers = Some(vec![configuration.issuer.clone()]);
            changed
        };
        if changed {
            self.keys.expire();
        }
    }

    pub fn issuers(&self) -> Option<Vec<String>> {
        lock(&self.location).issuers.clone()
    }

    pub fn accepts(&self, iss: Option<&str>) -> bool {
        match &lock(&self.location).issuers {
            None => self.discovery.is_none(),
            Some(issuers) => iss.is_some_and(|iss| issuers.iter().any(|known| known == iss)),
        }
    }

    pub fn bypasses(&self, claims: &Value) -> bool {
        let sub = claims.get("sub").and_then(Value::as_str);
        sub.is_some_and(|sub| self.bypass.iter().any(|pattern| pattern.is_match(sub)))
    }

    /// Why the source has no key, `None` when it has some. A source without keys
    /// asks for them as an unknown `kid` would.
    pub async fn unready(&self) -> Option<String> {
        self.discover().await;
        if let Some(discovery) = &self.discovery
            && self.issuers().is_none()
        {
            return Some(match discovery.error() {
                Some(error) => format!("OpenID configuration: {error}"),
                None => "OpenID configuration not fetched".to_owned(),
            });
        }
        for force in [false, true] {
            if self
                .keys
                .get(force)
                .await
                .0
                .is_some_and(|keys| !keys.is_empty())
            {
                return None;
            }
        }
        Some(match self.keys.error() {
            Some(error) => format!("JWK Set: {error}"),
            None => "no key in the JWK Set".to_owned(),
        })
    }
}

/// `*` matches any run of characters, everything else is literal.
fn subject_pattern(pattern: &str) -> Regex {
    let parts: Vec<String> = pattern.split('*').map(regex::escape).collect();
    Regex::new(&format!("^{}$", parts.join(".*"))).expect("escaped literals are a valid pattern")
}

fn openid_configuration_url(uri: &str) -> String {
    const PATH: &str = "/.well-known/openid-configuration";
    if uri.ends_with(PATH) {
        return uri.to_owned();
    }
    format!("{}{PATH}", uri.trim_end_matches('/'))
}

/// Bounds a JWK Set or a discovery document.
const MAX_DOCUMENT: usize = 1 << 20;

impl Fetcher {
    async fn fetch(
        &self,
        url: &str,
        token_file: Option<&std::path::Path>,
    ) -> Result<Vec<u8>, String> {
        let mut request = self.client.get(url);
        if let Some(file) = token_file {
            // Read at every fetch: a projected token is rotated on disk by the kubelet.
            let token = tokio::fs::read_to_string(file).await;
            let token = token.map_err(|e| format!("bearer token file {}: {e}", file.display()))?;
            request = request.bearer_auth(token.trim());
        }
        let mut response = request.send().await.map_err(causes)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!("HTTP {}", response.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(causes)? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_DOCUMENT {
                return Err("the response is larger than 1 MiB".to_owned());
            }
        }
        Ok(body)
    }
}

/// An error and what caused it: a TLS handshake, a refused connection. reqwest's
/// own message says neither.
fn causes(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut message = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(error) = cause {
        message.push_str(&format!(": {error}"));
        cause = error.source();
    }
    message
}

/// The public signature keys of a JWK Set; the others are skipped.
fn parse_jwks(body: &[u8], allowed: Option<&[Algorithm]>) -> Result<Vec<JwksKey>, String> {
    let set: Value = serde_json::from_slice(body).unwrap_or_default();
    let keys = set.get("keys").and_then(Value::as_array);
    let keys = keys.ok_or(r#"no "keys" array in the response"#)?;
    let parse = |jwk: &Value| {
        if jwk.get("use").and_then(Value::as_str) == Some("enc") {
            return None;
        }
        let key = Key::from_jwk(jwk)?;
        let declared = jwk.get("alg").filter(|alg| !alg.is_null());
        Some(JwksKey {
            kid: jwk
                .get("kid")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            algorithms: key_algorithms(&key.algorithms(), declared, allowed),
            key,
        })
    };
    Ok(keys.iter().filter_map(parse).collect())
}

/// The `alg` the JWK declares, provided its key type can verify it. Without
/// `alg`: the one the key type implies or, when algorithms are configured,
/// whichever of those the key type can verify - an RSA key may sign PS256 as
/// well. Empty when nothing fits: the key verifies no token.
fn key_algorithms(
    possible: &[Algorithm],
    declared: Option<&Value>,
    allowed: Option<&[Algorithm]>,
) -> Vec<Algorithm> {
    let candidates = match (declared, allowed) {
        (None, None) => &possible[..1],
        _ => possible,
    };
    let declared = declared.map(|alg| alg.as_str().and_then(Algorithm::named));
    let fits = |alg: &&Algorithm| {
        declared.is_none_or(|declared| declared == Some(**alg))
            && allowed.is_none_or(|allowed| allowed.contains(alg))
    };
    candidates.iter().filter(fits).copied().collect()
}
