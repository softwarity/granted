use std::borrow::Cow;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::request::Parts;
use futures_util::future::join_all;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use crate::caller::{Claims, Principal, Provider, ProviderFuture};
use crate::headers::header;
use crate::roles::{resolve_path, strings_of};

mod fetched;
mod keys;
mod source;

pub(crate) use fetched::Clock;
use fetched::FetchPolicy;
pub use keys::Algorithm;
use keys::{Key, decode, names};
use source::{Fetcher, JwksKey, Source};

/// The claims the caller's identity is read from. Each one accepts a dotted path
/// for a nested claim (Keycloak's `realm_access.roles`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimMapping {
    /// The username. `sub` by default.
    pub username: Cow<'static, str>,
    /// The roles: an array, or a string read as a JSON array or a comma-separated
    /// list. `roles` by default.
    pub roles: Cow<'static, str>,
    /// The tenant. `tenant` by default.
    pub tenant: Cow<'static, str>,
}

impl ClaimMapping {
    /// The "JWT Profile for OAuth 2.0 Access Tokens", with SCIM's `roles`. The default.
    pub const RFC9068: Self = Self::of("sub", "roles", "tenant");
    /// Microsoft Entra ID: the UPN in `preferred_username`, the tenant in `tid`.
    pub const AZURE_AD: Self = Self::of("preferred_username", "roles", "tid");
    /// Keycloak keeps the realm roles under `realm_access.roles`.
    pub const KEYCLOAK: Self = Self::of("preferred_username", "realm_access.roles", "tenant");
    /// Okta exposes the authorities as `groups`.
    pub const OKTA: Self = Self::of("sub", "groups", "tenant");

    const fn of(username: &'static str, roles: &'static str, tenant: &'static str) -> Self {
        Self {
            username: Cow::Borrowed(username),
            roles: Cow::Borrowed(roles),
            tenant: Cow::Borrowed(tenant),
        }
    }
}

impl Default for ClaimMapping {
    fn default() -> Self {
        Self::RFC9068
    }
}

/// The accepted `aud` values. A token passes when one of its audiences equals a
/// value or matches a pattern. Empty: not checked.
///
/// ```
/// use granted::{Audience, Regex};
///
/// let audience = Audience::new("orders-api").matching(Regex::new("^orders-").unwrap());
/// ```
#[derive(Clone, Debug, Default)]
pub struct Audience {
    values: Vec<String>,
    patterns: Vec<Regex>,
}

impl Audience {
    /// Accepts `value`.
    pub fn new(value: impl Into<String>) -> Self {
        Self::default().or(value)
    }

    /// Accepts `value` as well.
    pub fn or(mut self, value: impl Into<String>) -> Self {
        self.values.push(value.into());
        self
    }

    /// Accepts what `pattern` matches as well. Anchor it: `^orders-` rather than
    /// `orders-`.
    pub fn matching(mut self, pattern: Regex) -> Self {
        self.patterns.push(pattern);
        self
    }

    fn is_empty(&self) -> bool {
        self.values.is_empty() && self.patterns.is_empty()
    }

    fn accepts(&self, aud: Option<&Value>) -> bool {
        let audiences = match aud {
            Some(Value::Array(audiences)) => audiences.as_slice(),
            Some(single) => std::slice::from_ref(single),
            None => &[],
        };
        audiences.iter().filter_map(Value::as_str).any(|aud| {
            self.values.iter().any(|value| value == aud)
                || self.patterns.iter().any(|pattern| pattern.is_match(aud))
        })
    }
}

impl fmt::Display for Audience {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let patterns = self.patterns.iter().map(|pattern| format!("/{pattern}/"));
        let expected: Vec<String> = self.values.iter().cloned().chain(patterns).collect();
        f.write_str(&expected.join(" or "))
    }
}

/// An identity provider whose tokens are trusted: by its discovery document, or
/// by its issuer and JWK Set given outright.
#[derive(Clone, Debug, Default)]
pub struct OpenIdProvider {
    uri: Option<String>,
    issuer: Option<String>,
    jwks_uri: Option<String>,
    bearer_token_file: Option<PathBuf>,
    audience: Option<Audience>,
    bypass: Vec<String>,
    skip_readiness: bool,
}

impl OpenIdProvider {
    /// By the URI of its discovery document, or the URL it lives under
    /// (`/.well-known/openid-configuration` is then appended).
    pub fn discovery(uri: impl Into<String>) -> Self {
        Self {
            uri: Some(uri.into()),
            ..Self::default()
        }
    }

    /// By its issuer and JWK Set, for a provider whose document announces a
    /// `jwks_uri` the service cannot reach: the Kubernetes API server announces
    /// its internal control-plane address.
    pub fn issuer(issuer: impl Into<String>, jwks_uri: impl Into<String>) -> Self {
        Self {
            issuer: Some(issuer.into()),
            jwks_uri: Some(jwks_uri.into()),
            ..Self::default()
        }
    }

    /// A file holding a token sent as `Authorization: Bearer` to this provider -
    /// never to another. Read at every fetch, so a rotated token is picked up. The
    /// Kubernetes API server refuses to answer without one.
    pub fn bearer_token_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.bearer_token_file = Some(path.into());
        self
    }

    /// The audience of this provider's tokens, in place of
    /// [`JwtProviderBuilder::audience`].
    pub fn audience(mut self, audience: Audience) -> Self {
        self.audience = Some(audience);
        self
    }

    /// Adds a `sub` pattern (`*` matches anything) whose tokens, from this
    /// provider, pass every [`Granted::require`](crate::Granted::require):
    /// `system:serviceaccount:my-namespace:*` for the services of a namespace.
    pub fn bypass(mut self, pattern: impl Into<String>) -> Self {
        self.bypass.push(pattern.into());
        self
    }

    /// Leaves this provider out of [`JwtProvider::ready`]: the Kubernetes API
    /// server, whose keys only verify service accounts. Its outage mustn't take
    /// the service out of its users' traffic.
    pub fn skip_readiness(mut self) -> Self {
        self.skip_readiness = true;
        self
    }
}

/// A [`JwtProviderBuilder`] that can't build: what is wrong with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "granted: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Why [`JwtProvider::ready`] isn't: each provider without keys, and the reason -
/// a status, a TLS handshake, a timeout; never a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotReady(String);

impl fmt::Display for NotReady {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "granted: no keys from {}", self.0)
    }
}

impl std::error::Error for NotReady {}

/// Configures a [`JwtProvider`]: where the keys come from, which algorithms they
/// verify, what the token must say, and which claims carry the identity.
#[derive(Clone, Default)]
pub struct JwtProviderBuilder {
    claims: ClaimMapping,
    key: Option<String>,
    key_file: Option<PathBuf>,
    jwks_uri: Option<String>,
    providers: Vec<OpenIdProvider>,
    algorithms: Option<Vec<Algorithm>>,
    issuers: Vec<String>,
    audience: Audience,
    cache_max_age: Option<Duration>,
    cooldown: Option<Duration>,
    timeout: Option<Duration>,
    client: Option<reqwest::Client>,
    unverified: bool,
}

impl fmt::Debug for JwtProviderBuilder {
    // Never the key: it may be a shared secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwtProviderBuilder(..)")
    }
}

impl JwtProviderBuilder {
    /// The claims carrying the identity.
    pub fn claims(mut self, claims: ClaimMapping) -> Self {
        self.claims = claims;
        self
    }

    /// A PEM public key - or, with `HS*` algorithms, the shared secret.
    pub fn key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// A file holding the [`key`](Self::key), read once by [`build`](Self::build).
    pub fn key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.key_file = Some(path.into());
        self
    }

    /// The URL of the JWK Set the identity provider publishes. Keys are fetched on
    /// first use, cached, and re-fetched when a token fails verification: a key
    /// rotation needs no restart. Each key verifies with its own algorithm, never
    /// the one the token announces.
    pub fn jwks_uri(mut self, uri: impl Into<String>) -> Self {
        self.jwks_uri = Some(uri.into());
        self
    }

    /// Adds an identity provider to trust. A token is verified only with the keys
    /// of the provider whose issuer is its `iss`; any other `iss` is refused, and
    /// no URL is ever taken from the token. Can be combined with
    /// [`jwks_uri`](Self::jwks_uri), which then needs an [`issuer`](Self::issuer).
    pub fn provider(mut self, provider: OpenIdProvider) -> Self {
        self.providers.push(provider);
        self
    }

    /// The algorithms accepted. With a [`key`](Self::key): `ES256` by default; all
    /// `HS*` or none of them. With a JWK Set: optional, an allowlist.
    pub fn algorithms(mut self, algorithms: impl IntoIterator<Item = Algorithm>) -> Self {
        self.algorithms = Some(algorithms.into_iter().collect());
        self
    }

    /// Adds an accepted `iss`. Not checked when there is none.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuers.push(issuer.into());
        self
    }

    /// The accepted `aud`. Not checked by default.
    pub fn audience(mut self, audience: Audience) -> Self {
        self.audience = audience;
        self
    }

    /// The age after which a JWK Set or a discovery document is re-fetched, so a
    /// withdrawn key stops being accepted. 10 minutes by default.
    pub fn jwks_cache_max_age(mut self, age: Duration) -> Self {
        self.cache_max_age = Some(age);
        self
    }

    /// Never two fetches of a JWK Set or a discovery document closer than this, so
    /// tokens with forged `kid`s or issuers can't make the service hammer the
    /// identity provider. 30 seconds by default.
    pub fn jwks_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = Some(cooldown);
        self
    }

    /// The timeout of a fetch. 5 seconds by default.
    pub fn jwks_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Fetches the JWK Sets and the discovery documents with `client`: a private
    /// certificate authority, a proxy.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.client = Some(client);
        self
    }

    /// Reads the claims of a token whose signature is NOT checked, for a service
    /// only reachable through a gateway that already verified it. Anyone else can
    /// write any claim. Exclusive with every key.
    pub fn unverified(mut self) -> Self {
        self.unverified = true;
        self
    }

    /// Checks the configuration. Nothing is fetched yet: the JWK Sets and the
    /// discovery documents are read on the first token.
    pub fn build(self) -> Result<JwtProvider, ConfigError> {
        self.checked().map_err(ConfigError)
    }

    fn checked(self) -> Result<JwtProvider, String> {
        let keyed = self.key.is_some() || self.key_file.is_some();
        let discovers = !self.providers.is_empty();
        let jwks = self.jwks_uri.is_some() || discovers;
        let refuse = |wrong: bool, why: &str| if wrong { Err(why.to_owned()) } else { Ok(()) };
        for provider in &self.providers {
            let empty = |uri: &Option<String>| uri.as_deref() == Some("");
            refuse(
                empty(&provider.uri) || empty(&provider.issuer) || empty(&provider.jwks_uri),
                "each provider needs a discovery uri - or an issuer and a jwks_uri",
            )?;
            refuse(
                provider.bypass.iter().any(String::is_empty),
                "bypass takes a sub pattern, e.g. system:serviceaccount:my-namespace:*",
            )?;
        }
        refuse(
            self.key.is_some() && self.key_file.is_some(),
            "key and key_file are the same key given twice: set one",
        )?;
        refuse(
            jwks && keyed,
            "jwks_uri and provider cannot be combined with key or key_file",
        )?;
        refuse(
            discovers && !self.issuers.is_empty() && self.jwks_uri.is_none(),
            "issuer applies to jwks_uri only: a provider has its own",
        )?;
        // Without it, its keys would be tried on any token - the providers' included.
        refuse(
            discovers && self.jwks_uri.is_some() && self.issuers.is_empty(),
            "jwks_uri needs an issuer when combined with provider, to route its tokens",
        )?;
        refuse(
            self.unverified && (keyed || jwks),
            "unverified cannot be combined with a key: a token is either verified or not",
        )?;
        // An unverified token's claims can say anything: checking them would only look secure.
        refuse(
            !keyed && !jwks && !(self.issuers.is_empty() && self.audience.is_empty()),
            "issuer and audience need a key to verify the token: key, key_file, jwks_uri or provider",
        )?;
        refuse(
            !keyed && !jwks && !self.unverified,
            "no key to verify tokens with: set key, key_file, jwks_uri or provider - or unverified, behind a gateway that verifies them",
        )?;
        let mut algorithms = self.algorithms;
        refuse(
            algorithms.as_ref().is_some_and(Vec::is_empty),
            "algorithms is an empty list: no token could be verified",
        )?;
        if jwks {
            // A JWK Set publishes public keys: the shared-secret HS* have no place here.
            let given = algorithms.iter().flatten().copied();
            let refused: Vec<_> = given.filter(|alg| alg.is_hmac()).collect();
            if !refused.is_empty() {
                let accepted = names(&Algorithm::ASYMMETRIC);
                let refused = names(&refused);
                return Err(format!(
                    "{refused} cannot be used with a JWK Set, which accepts {accepted}"
                ));
            }
        }
        let mut key = None;
        if keyed {
            let material = match (self.key, self.key_file) {
                (Some(key), _) => key,
                (None, Some(file)) => std::fs::read_to_string(&file)
                    .map_err(|e| format!("key_file {}: {e}", file.display()))?,
                (None, None) => unreachable!("keyed"),
            };
            // The default is for a key only: with a JWK Set, each key brings its own algorithm.
            let wanted = algorithms.unwrap_or_else(|| vec![Algorithm::ES256]);
            let (loaded, usable) = load_key(&material, &wanted)?;
            key = Some(loaded);
            algorithms = Some(usable);
        }
        let client = match self.client {
            Some(client) => client,
            None => reqwest::Client::builder()
                .build()
                .map_err(|e| format!("no HTTP client: {e}"))?,
        };
        let fetcher = Fetcher {
            client,
            policy: FetchPolicy {
                max_age: self.cache_max_age.unwrap_or(Duration::from_secs(600)),
                cooldown: self.cooldown.unwrap_or(Duration::from_secs(30)),
                timeout: self.timeout.unwrap_or(Duration::from_secs(5)),
            },
            clock: Clock::default(),
            algorithms: algorithms.clone(),
        };
        let mut sources = Vec::new();
        if let Some(uri) = self.jwks_uri {
            let lone = OpenIdProvider {
                jwks_uri: Some(uri),
                ..OpenIdProvider::default()
            };
            let issuers = (!self.issuers.is_empty()).then(|| self.issuers.clone());
            sources.push(Source::new(&fetcher, lone, issuers, self.audience.clone()));
        }
        for provider in self.providers {
            let issuers = provider.issuer.clone().map(|issuer| vec![issuer]);
            let audience = provider.audience.clone().unwrap_or(self.audience.clone());
            sources.push(Source::new(&fetcher, provider, issuers, audience));
        }
        Ok(JwtProvider(Arc::new(Inner {
            claims: self.claims,
            algorithms,
            key,
            issuers: self.issuers,
            audience: self.audience,
            sources,
            clock: fetcher.clock,
        })))
    }
}

/// The key - a shared secret for `HS*`, a PEM public key otherwise - and those of
/// `wanted` it can verify.
fn load_key(material: &str, wanted: &[Algorithm]) -> Result<(Key, Vec<Algorithm>), String> {
    let key = if wanted.iter().any(|alg| alg.is_hmac()) {
        if !wanted.iter().all(|alg| alg.is_hmac()) {
            // Accepting both is what RS/HS confusion attacks rely on.
            return Err("algorithms mixes HS* with asymmetric algorithms: a key is a shared secret or a public key, not both".to_owned());
        }
        if material.is_empty() {
            return Err("the shared secret is empty".to_owned());
        }
        Key::Secret(material.as_bytes().to_vec())
    } else {
        Key::from_pem(material)
            .ok_or("key is not a PEM public key (RSA, P-256, P-384, P-521 or Ed25519)")?
    };
    let possible = key.algorithms();
    let usable: Vec<_> = wanted
        .iter()
        .copied()
        .filter(|alg| possible.contains(alg))
        .collect();
    if usable.is_empty() {
        let (wanted, possible) = (names(wanted), names(&possible));
        return Err(format!(
            "this key can't verify {wanted}: it verifies {possible}"
        ));
    }
    Ok((key, usable))
}

/// Reads the caller from a verified JWT carried in the
/// `Authorization: Bearer <token>` header. A token that is missing, malformed or
/// fails verification gives an anonymous caller: it is up to the specs to refuse
/// it. The identity headers a gateway would send are never read. Cheap to clone.
///
/// ```
/// use granted::{ClaimMapping, Granted, JwtProvider};
///
/// # fn main() -> Result<(), granted::ConfigError> {
/// let provider = JwtProvider::builder()
///     .claims(ClaimMapping::KEYCLOAK)
///     .jwks_uri("https://sso.example.com/realms/acme/protocol/openid-connect/certs")
///     .build()?;
/// let granted = Granted::builder().provider(provider).build();
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct JwtProvider(Arc<Inner>);

struct Inner {
    claims: ClaimMapping,
    algorithms: Option<Vec<Algorithm>>,
    /// `None` with a JWK Set - or, without `sources`, for unverified tokens.
    key: Option<Key>,
    issuers: Vec<String>,
    audience: Audience,
    sources: Vec<Source>,
    #[cfg_attr(not(test), allow(dead_code))]
    clock: Clock,
}

impl fmt::Debug for JwtProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwtProvider(..)")
    }
}

/// Why a token was refused.
enum Failure {
    /// Another key may do better: the set is worth re-fetching.
    Signature(String),
    /// Its signature matched, and its dates, issuer or audience are wrong: no
    /// other key can do better.
    Claims(String),
}

fn signature(why: &str) -> Failure {
    Failure::Signature(why.to_owned())
}

#[derive(Deserialize)]
struct Header {
    alg: Option<String>,
    kid: Option<String>,
    /// Extensions the verifier must understand (RFC 7515, 4.1.11): it knows none.
    crit: Option<Value>,
}

/// A compact JWS, decoded but not verified: enough to route it.
struct Token<'a> {
    signed: &'a [u8],
    signature: Vec<u8>,
    alg: Option<Algorithm>,
    kid: String,
    payload: Value,
}

impl<'a> Token<'a> {
    fn parse(compact: &'a str) -> Option<Self> {
        let (signed, signature) = compact.rsplit_once('.')?;
        let (header, payload) = signed.split_once('.')?;
        if payload.contains('.') {
            return None;
        }
        let header: Header = serde_json::from_slice(&decode(header)?).ok()?;
        let payload: Value = serde_json::from_slice(&decode(payload)?).ok()?;
        if header.crit.is_some() || !payload.is_object() {
            return None;
        }
        Some(Self {
            signed: signed.as_bytes(),
            signature: decode(signature)?,
            alg: header.alg.as_deref().and_then(Algorithm::named),
            kid: header.kid.unwrap_or_default(),
            payload,
        })
    }

    /// The algorithm must be one of `algorithms` - the key's: the token's `alg`
    /// only has to agree. Taking it from the token is what `alg: none` and RS/HS
    /// confusion attacks rely on.
    fn verify(
        &self,
        key: &Key,
        algorithms: &[Algorithm],
        issuers: &[String],
        audience: &Audience,
    ) -> Result<(), Failure> {
        let Some(alg) = self.alg.filter(|alg| algorithms.contains(alg)) else {
            return Err(signature("invalid algorithm"));
        };
        if !key.verifies(alg, self.signed, &self.signature) {
            return Err(signature("invalid signature"));
        }
        self.validate(issuers, audience)
    }

    /// Its dates, then its audience and issuer when they are expected.
    fn validate(&self, issuers: &[String], audience: &Audience) -> Result<(), Failure> {
        let claims = &self.payload;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let now = now.as_secs() as f64;
        let refuse = |why: &str| Err(Failure::Claims(why.to_owned()));
        if let Some(nbf) = claims.get("nbf") {
            match nbf.as_f64() {
                None => return refuse("invalid nbf value"),
                Some(nbf) if nbf > now => return refuse("jwt not active"),
                Some(_) => {}
            }
        }
        if let Some(exp) = claims.get("exp") {
            match exp.as_f64() {
                None => return refuse("invalid exp value"),
                Some(exp) if now >= exp => return refuse("jwt expired"),
                Some(_) => {}
            }
        }
        if !audience.is_empty() && !audience.accepts(claims.get("aud")) {
            return refuse(&format!("jwt audience invalid. expected: {audience}"));
        }
        let iss = claims.get("iss").and_then(Value::as_str);
        if !issuers.is_empty() && !issuers.iter().any(|known| Some(known.as_str()) == iss) {
            return refuse(&format!(
                "jwt issuer invalid. expected: {}",
                issuers.join(",")
            ));
        }
        Ok(())
    }

    /// Verifies with the key matching `kid` or, when the token has none, with each
    /// key in turn.
    fn verify_with(&self, keys: &[JwksKey], source: &Source) -> Result<(), Failure> {
        let issuers = source.issuers().unwrap_or_default();
        let mut failure = signature("no JWKS key matches the token");
        for key in keys {
            if !self.kid.is_empty() && key.kid != self.kid {
                continue;
            }
            match self.verify(&key.key, &key.algorithms, &issuers, &source.audience) {
                Err(Failure::Signature(why)) => failure = Failure::Signature(why),
                decided => return decided,
            }
        }
        Err(failure)
    }
}

impl JwtProvider {
    /// Starts configuring one.
    pub fn builder() -> JwtProviderBuilder {
        JwtProviderBuilder::default()
    }

    /// Whether the keys of the identity providers are at hand: without them every
    /// token is refused, so the service isn't ready to serve. Wire it to your
    /// readiness endpoint.
    ///
    /// It asks what a verification asks, through the same cache and cooldown:
    /// probing it in a loop never fetches more than once per
    /// [`jwks_cooldown`](JwtProviderBuilder::jwks_cooldown). With a key, or
    /// unverified, there is nothing to wait for. Bound the wait with
    /// `tokio::time::timeout`: the fetch itself, which other requests may share,
    /// goes on.
    pub async fn ready(&self) -> Result<(), NotReady> {
        let waited = self.0.sources.iter().filter(|source| source.readiness);
        let checks = waited.map(|source| async move {
            let why = source.unready().await?;
            Some(format!("{}: {why}", source.label))
        });
        let down: Vec<String> = join_all(checks).await.into_iter().flatten().collect();
        if down.is_empty() {
            Ok(())
        } else {
            Err(NotReady(down.join("; ")))
        }
    }

    /// The claims of the token, and whether they bypass the specs.
    async fn verify(&self, compact: &str) -> Result<(Value, bool), String> {
        let token = Token::parse(compact).ok_or("jwt malformed")?;
        let inner = &*self.0;
        if !inner.sources.is_empty() {
            let bypassed = self.verify_with_jwks(&token).await?;
            return Ok((token.payload, bypassed));
        }
        if let Some(key) = &inner.key {
            let algorithms = inner.algorithms.as_deref().unwrap_or_default();
            match token.verify(key, algorithms, &inner.issuers, &inner.audience) {
                Ok(()) => {}
                Err(Failure::Signature(why) | Failure::Claims(why)) => return Err(why),
            }
        }
        Ok((token.payload, false))
    }

    /// Routes the token to the JWK Set of its issuer and verifies it with the
    /// cached keys; on failure, re-fetches the set once and retries: the identity
    /// provider may have rotated its keys.
    async fn verify_with_jwks(&self, token: &Token<'_>) -> Result<bool, String> {
        let sources = &self.0.sources;
        let iss = token.payload.get("iss").and_then(Value::as_str);
        // Only the documents that may announce the token's issuer are awaited: a
        // hung provider doesn't slow down the others.
        let known: Vec<_> = sources
            .iter()
            .filter(|source| source.accepts(iss))
            .collect();
        let discover = if known.is_empty() {
            sources.iter().collect()
        } else {
            known
        };
        join_all(discover.into_iter().map(Source::discover)).await;

        let mut failure = None;
        for source in sources.iter().filter(|source| source.accepts(iss)) {
            let mut generation = None;
            for force in [false, true] {
                let (keys, fetched) = source.keys.get(force).await;
                if generation.replace(fetched) == Some(fetched) {
                    break; // Nothing new.
                }
                let keys = keys.as_deref().map(Vec::as_slice).unwrap_or_default();
                match token.verify_with(keys, source) {
                    Ok(()) => return Ok(source.bypasses(&token.payload)),
                    Err(Failure::Signature(why)) => failure = Some(why),
                    Err(Failure::Claims(why)) => {
                        failure = Some(why);
                        break;
                    }
                }
            }
        }
        Err(failure.unwrap_or_else(|| {
            let known: Vec<_> = sources
                .iter()
                .filter_map(Source::issuers)
                .flatten()
                .collect();
            if known.is_empty() {
                return "jwt issuer invalid: no OpenID configuration fetched yet".to_owned();
            }
            format!("jwt issuer invalid. expected: {}", known.join(" or "))
        }))
    }

    async fn principal(&self, request: &Parts) -> Principal {
        // The token after the scheme of the Authorization header.
        let authorization = header(&request.headers, "authorization").unwrap_or_default();
        let Some(token) = authorization.split_whitespace().nth(1) else {
            return Principal::default();
        };
        let inner = &*self.0;
        let (claims, bypassed) = match self.verify(token).await {
            Ok(verified) => verified,
            Err(why) => {
                // Never the token nor the key: the request simply goes on anonymous.
                let label = inner.algorithms.as_deref().map_or("JWKS".to_owned(), names);
                tracing::warn!("JWT verification failed ({label}): {why}");
                return Principal::default();
            }
        };
        let text = |path: &str| {
            let value = resolve_path(&claims, path).and_then(Value::as_str);
            value.unwrap_or_default().to_owned()
        };
        let mut username = text(&inner.claims.username);
        if username.is_empty() && bypassed {
            // A service account has no `preferred_username`: its `sub` names it.
            username = text("sub");
        }
        Principal {
            username,
            roles: strings_of(resolve_path(&claims, &inner.claims.roles)),
            tenant: Some(text(&inner.claims.tenant)),
            bypassed,
            claims: Claims::new(move |name| resolve_path(&claims, name).cloned()),
        }
    }

    /// The clock a test moves.
    #[cfg(test)]
    pub(crate) fn clock(&self) -> Clock {
        self.0.clock.clone()
    }
}

impl Provider for JwtProvider {
    fn resolve<'a>(&'a self, request: &'a Parts) -> ProviderFuture<'a> {
        Box::pin(self.principal(request))
    }
}

#[cfg(test)]
pub(crate) mod keys_for_tests {
    pub(crate) use super::keys::{Key, decode};
}
