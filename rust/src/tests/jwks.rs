use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::{Json, Router};
use serde_json::{Value, json};

use super::jwt::*;
use super::support::*;
use crate::Algorithm::*;
use crate::*;

/// A local identity provider: a JWK Set, a discovery document, and how often each
/// was fetched, with what.
#[derive(Clone)]
struct Idp {
    url: String,
    state: Arc<Mutex<Served>>,
}

#[derive(Default)]
struct Served {
    keys: Vec<Value>,
    status: u16,
    delay: Duration,
    fetches: usize,
    discoveries: usize,
    issuer: String,
    authorization: String,
}

async fn serve(State(idp): State<Idp>, request: Request) -> (StatusCode, Json<Value>) {
    let (delay, status, body) = {
        let mut state = idp.state.lock().unwrap();
        let authorization = request.headers().get("authorization");
        state.authorization = authorization.map_or("", |v| v.to_str().unwrap()).to_owned();
        let body = if request
            .uri()
            .path()
            .ends_with("/.well-known/openid-configuration")
        {
            state.discoveries += 1;
            json!({ "issuer": state.issuer, "jwks_uri": format!("{}/jwks.json", idp.url) })
        } else {
            state.fetches += 1;
            json!({ "keys": state.keys })
        };
        (state.delay, state.status, body)
    };
    tokio::time::sleep(delay).await;
    (StatusCode::from_u16(status).unwrap(), Json(body))
}

impl Idp {
    async fn start(issuer: &str, keys: Vec<Value>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served = Served {
            keys,
            status: 200,
            issuer: issuer.into(),
            ..Served::default()
        };
        let idp = Self {
            url,
            state: Arc::new(Mutex::new(served)),
        };
        let app = Router::new().fallback(serve).with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        idp
    }

    fn set(&self, f: impl FnOnce(&mut Served)) {
        f(&mut self.state.lock().unwrap());
    }

    fn fetches(&self) -> usize {
        self.state.lock().unwrap().fetches
    }

    fn discoveries(&self) -> usize {
        self.state.lock().unwrap().discoveries
    }

    fn jwks(&self) -> JwtProviderBuilder {
        JwtProvider::builder().jwks_uri(format!("{}/jwks.json", self.url))
    }

    fn discovery(&self) -> OpenIdProvider {
        OpenIdProvider::discovery(&self.url)
    }
}

/// A `Granted`, and how to move its clock.
fn on_a_clock(builder: JwtProviderBuilder) -> (Granted, impl Fn(u64)) {
    let provider = builder.build().unwrap();
    let clock = provider.clock();
    let advance = move |seconds| *clock.skew.lock().unwrap() += Duration::from_secs(seconds);
    (Granted::builder().provider(provider).build(), advance)
}

fn alice() -> Value {
    json!({ "sub": "alice", "roles": ["ADMIN"] })
}

const MINUTE: Duration = Duration::from_secs(60);

#[tokio::test]
async fn one_set_verifies_every_type_of_key() {
    let logs = Logs::capture();
    let keys = [
        rsa_key("rsa"),
        ec_key("p256", "ES256"),
        ec_key("p384", "ES384"),
        ec_key("p521", "ES512"),
        ed_key("ed"),
    ];
    let idp = Idp::start("", keys.iter().map(TestKey::jwk).collect()).await;
    let g = granted(idp.jwks());
    for key in &keys {
        assert_eq!(
            username(&g, &key.sign(alice())).await,
            "alice",
            "{}",
            key.alg
        );
    }
    assert_eq!((idp.fetches(), logs.take()), (1, String::new()));

    // Published without alg, it comes from the key's type - whatever the token says.
    idp.set(|s| s.keys = keys.iter().map(TestKey::jwk_without_alg).collect());
    let g = granted(idp.jwks());
    for key in &keys {
        assert_eq!(
            username(&g, &key.sign(alice())).await,
            "alice",
            "{}",
            key.alg
        );
    }
    assert_eq!(
        username(&g, &keys[0].sign_as("RS384", "rsa", alice())).await,
        ANONYMOUS
    );
    assert_eq!(
        username(&g, &keys[0].sign_as("PS256", "rsa", alice())).await,
        ANONYMOUS
    );
    // ...unless the allowlist chooses.
    let g = granted(idp.jwks().algorithms([PS256]));
    assert_eq!(
        username(&g, &keys[0].sign_as("PS256", "rsa", alice())).await,
        "alice"
    );
    assert_eq!(username(&g, &keys[0].sign(alice())).await, ANONYMOUS);
}

#[tokio::test]
async fn a_token_that_does_not_match_its_key_is_refused() {
    let logs = Logs::capture();
    let (key, ec) = (rsa_key("key-a"), ec_key("key-ec", "ES256"));
    let idp = Idp::start("", vec![key.jwk(), ec.jwk()]).await;
    let g = granted(idp.jwks());
    assert_eq!(
        username(&g, &key.sign_as("RS256", "unknown", alice())).await,
        ANONYMOUS
    );
    assert!(
        logs.take()
            .contains("JWT verification failed (JWKS): no JWKS key matches the token")
    );
    for token in [
        key.sign_as("RS384", "key-a", alice()),
        hs256(key.pem().as_bytes(), "key-a", alice()),
        unsigned("key-a", alice()),
    ] {
        assert_eq!(username(&g, &token).await, ANONYMOUS);
        assert!(logs.take().contains("invalid algorithm"));
    }
    let g = granted(idp.jwks().algorithms([RS256, EdDSA]));
    assert_eq!(username(&g, &key.sign(alice())).await, "alice");
    assert_eq!(username(&g, &ec.sign(alice())).await, ANONYMOUS);
    assert!(
        logs.take()
            .contains("JWT verification failed (RS256, EdDSA): invalid algorithm")
    );
}

#[tokio::test]
async fn keys_that_cannot_sign_a_token_are_ignored() {
    let (rsa, ec, encryption) = (rsa_key("rsa"), ec_key("ec", "ES256"), rsa_key("enc"));
    let (mut wrong_rsa, mut wrong_ec, mut enc) = (rsa.jwk(), ec.jwk(), encryption.jwk());
    wrong_rsa["alg"] = "ES256".into();
    wrong_ec["alg"] = "HS256".into();
    enc["use"] = "enc".into();
    let oct = json!({ "kty": "oct", "k": b64("shared-secret"), "kid": "hmac" });
    let idp = Idp::start(
        "",
        vec![
            wrong_rsa,
            wrong_ec,
            enc,
            oct,
            json!(42),
            json!({ "kty": "RSA" }),
        ],
    )
    .await;
    let g = granted(idp.jwks());
    for token in [
        rsa.sign(alice()),
        ec.sign(alice()),
        encryption.sign(alice()),
        hs256(b"shared-secret", "hmac", alice()),
    ] {
        assert_eq!(username(&g, &token).await, ANONYMOUS);
    }
}

#[tokio::test]
async fn a_rotated_key_is_fetched_at_most_once_per_cooldown() {
    let (a, b, outsider) = (rsa_key("key-a"), rsa_key("key-b"), rsa_key("outsider"));
    let idp = Idp::start("", vec![a.jwk()]).await;
    let (g, advance) = on_a_clock(idp.jwks());
    assert_eq!(username(&g, &a.sign(alice())).await, "alice");
    idp.set(|s| s.keys = vec![a.jwk(), b.jwk()]);
    // Within the cooldown, not yet.
    assert_eq!(username(&g, &b.sign(alice())).await, ANONYMOUS);
    advance(31);
    assert_eq!(username(&g, &b.sign(alice())).await, "alice");
    assert_eq!(idp.fetches(), 2);
    advance(31);
    for kid in ["forged-1", "forged-2", "forged-3"] {
        assert_eq!(
            username(&g, &outsider.sign_as("RS256", kid, alice())).await,
            ANONYMOUS
        );
    }
    assert_eq!(idp.fetches(), 3);
    // Without a kid, every key is tried.
    assert_eq!(
        username(&g, &b.sign_as("RS256", "", alice())).await,
        "alice"
    );
}

#[tokio::test]
async fn concurrent_requests_share_a_fetch_that_outlives_them() {
    let key = ec_key("key", "ES256");
    let idp = Idp::start("", vec![key.jwk()]).await;
    idp.set(|s| s.delay = Duration::from_millis(100));
    let g = granted(idp.jwks());
    let token = key.sign(alice());
    // The caller that started the fetch hangs up: the others still get the keys.
    let first = tokio::time::timeout(Duration::from_millis(30), username(&g, &token)).await;
    assert!(first.is_err());
    let names = tokio::join!(
        username(&g, &token),
        username(&g, &token),
        username(&g, &token)
    );
    assert_eq!(names, ("alice".into(), "alice".into(), "alice".into()));
    assert_eq!(idp.fetches(), 1);
}

#[tokio::test]
async fn an_old_set_is_fetched_again_and_kept_through_an_outage() {
    let logs = Logs::capture();
    let (a, b) = (ec_key("key-a", "ES256"), ec_key("key-b", "ES256"));
    let idp = Idp::start("", vec![a.jwk()]).await;
    let (g, advance) = on_a_clock(idp.jwks().jwks_cache_max_age(MINUTE));
    username(&g, &a.sign(alice())).await;
    idp.set(|s| s.status = 503);
    advance(61);
    assert_eq!(username(&g, &a.sign(alice())).await, "alice");
    let logged = logs.take();
    assert!(
        idp.fetches() == 2 && logged.contains("JWKS fetch failed") && logged.contains("HTTP 503"),
        "{logged}"
    );
    // A withdrawn key stops being accepted.
    idp.set(|s| (s.status, s.keys) = (200, vec![b.jwk()]));
    advance(61);
    assert_eq!(username(&g, &a.sign(alice())).await, ANONYMOUS);
    assert_eq!(idp.fetches(), 3);
}

#[tokio::test]
async fn a_wrong_claim_does_not_fetch_the_keys_again() {
    let logs = Logs::capture();
    let key = ec_key("key", "ES256");
    let idp = Idp::start("", vec![key.jwk()]).await;
    let (g, advance) = on_a_clock(
        idp.jwks()
            .issuer("https://idp.acme")
            .audience(Audience::new("orders-api")),
    );
    let claims =
        |iss: &str, aud: &str, exp| json!({ "sub": "alice", "iss": iss, "aud": aud, "exp": exp });
    assert_eq!(
        username(
            &g,
            &key.sign(claims("https://idp.acme", "orders-api", now() + 60))
        )
        .await,
        "alice"
    );
    advance(31);
    for (claims, why) in [
        (
            claims("https://idp.acme", "orders-api", now() - 60),
            "jwt expired",
        ),
        (
            claims("https://idp.acme", "billing-api", now() + 60),
            "jwt audience invalid. expected: orders-api",
        ),
        (
            claims("https://evil.example", "orders-api", now() + 60),
            "jwt issuer invalid. expected: https://idp.acme",
        ),
    ] {
        assert_eq!(username(&g, &key.sign(claims)).await, ANONYMOUS);
        assert!(logs.take().contains(why), "{why}");
    }
    assert_eq!(idp.fetches(), 1);
    // No token: nothing fetched, nothing logged.
    caller_of(&g, get(&[])).await;
    assert_eq!((idp.fetches(), logs.take()), (1, String::new()));
}

#[tokio::test]
async fn a_set_that_does_not_answer_leaves_the_caller_anonymous() {
    let logs = Logs::capture();
    let key = ec_key("key", "ES256");
    let idp = Idp::start("", vec![key.jwk()]).await;
    idp.set(|s| s.delay = Duration::from_secs(60));
    let g = granted(idp.jwks().jwks_timeout(Duration::from_millis(100)));
    assert_eq!(username(&g, &key.sign(alice())).await, ANONYMOUS);
    let logged = logs.take();
    assert!(
        logged.contains("JWKS fetch failed") && logged.contains("timeout"),
        "{logged}"
    );
}

const KUBERNETES: &str = "https://kubernetes.default.svc.cluster.local";
const GATEWAY: &str = "https://gateway.acme";

#[tokio::test]
async fn each_token_is_verified_by_its_own_provider() {
    let logs = Logs::capture();
    let (cluster_key, idp_key) = (rsa_key("cluster"), ec_key("idp", "ES256"));
    let kubernetes = Idp::start(KUBERNETES, vec![cluster_key.jwk()]).await;
    let gateway = Idp::start(GATEWAY, vec![idp_key.jwk()]).await;
    let token_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token_file.path(), "pod-token\n").unwrap();
    let service = "system:serviceaccount:my-namespace:billing";
    let cluster = OpenIdProvider::discovery(format!(
        "{}/.well-known/openid-configuration",
        kubernetes.url
    ))
    .bearer_token_file(token_file.path())
    .bypass("system:serviceaccount:my-namespace:*");
    let mapping = ClaimMapping {
        username: "preferred_username".into(),
        ..ClaimMapping::default()
    };
    let g = granted(
        JwtProvider::builder()
            .claims(mapping)
            .provider(gateway.discovery())
            .provider(cluster),
    );

    let user = |iss: &str| json!({ "sub": "f81d4fae", "preferred_username": "alice", "iss": iss });
    assert_eq!(username(&g, &idp_key.sign(user(GATEWAY))).await, "alice");
    logs.take();
    assert_eq!(
        username(&g, &idp_key.sign(user("https://evil.example"))).await,
        ANONYMOUS
    );
    assert!(logs.take().contains("jwt issuer invalid. expected:"));
    // Never with the keys of another issuer.
    assert_eq!(
        username(&g, &cluster_key.sign(user(GATEWAY))).await,
        ANONYMOUS
    );

    let closed = behind(g.require(is_false()));
    let account = |sub: &str, iss: &str| json!({ "sub": sub, "iss": iss });
    let (status, body) = call(
        &closed,
        bearer(&cluster_key.sign(account(service, KUBERNETES))),
    )
    .await;
    assert!(
        status == StatusCode::OK && body.contains(service),
        "{status} {body}"
    );
    let other = "system:serviceaccount:other:billing";
    assert_eq!(
        call(
            &closed,
            bearer(&cluster_key.sign(account(other, KUBERNETES)))
        )
        .await
        .0,
        403
    );
    // Never on a claim alone: the same sub from the gateway is checked.
    assert_eq!(
        call(&closed, bearer(&idp_key.sign(account(service, GATEWAY))))
            .await
            .0,
        403
    );
    // The bearer token goes to its own provider only.
    assert_eq!(
        kubernetes.state.lock().unwrap().authorization,
        "Bearer pod-token"
    );
    assert_eq!(gateway.state.lock().unwrap().authorization, "");
}

#[tokio::test]
async fn a_provider_can_be_given_without_discovery() {
    let key = ec_key("key", "ES256");
    let idp = Idp::start("https://announced.elsewhere", vec![key.jwk()]).await;
    let g = granted(JwtProvider::builder().provider(OpenIdProvider::issuer(
        KUBERNETES,
        format!("{}/jwks", idp.url),
    )));
    assert_eq!(
        username(&g, &key.sign(json!({ "sub": "alice", "iss": KUBERNETES }))).await,
        "alice"
    );
    assert_eq!(
        username(&g, &key.sign(json!({ "sub": "alice" }))).await,
        ANONYMOUS
    );
    assert_eq!(idp.discoveries(), 0);
}

#[tokio::test]
async fn the_discovery_document_is_cached_and_its_token_file_re_read() {
    let key = ec_key("idp", "ES256");
    let idp = Idp::start(GATEWAY, vec![key.jwk()]).await;
    let token_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token_file.path(), "first").unwrap();
    let provider = idp.discovery().bearer_token_file(token_file.path());
    let (g, advance) = on_a_clock(
        JwtProvider::builder()
            .provider(provider)
            .jwks_cache_max_age(MINUTE),
    );
    let token = key.sign(json!({ "sub": "alice", "iss": GATEWAY }));
    for _ in 0..3 {
        assert_eq!(username(&g, &token).await, "alice");
    }
    assert_eq!((idp.discoveries(), idp.fetches()), (1, 1));
    assert_eq!(idp.state.lock().unwrap().authorization, "Bearer first");
    std::fs::write(token_file.path(), "rotated\n").unwrap();
    advance(61);
    assert_eq!(username(&g, &token).await, "alice");
    assert_eq!((idp.discoveries(), idp.fetches()), (2, 2));
    assert_eq!(idp.state.lock().unwrap().authorization, "Bearer rotated");
    advance(61);
    for iss in ["https://forged-1", "https://forged-2", "https://forged-3"] {
        assert_eq!(
            username(&g, &key.sign(json!({ "sub": "mallory", "iss": iss }))).await,
            ANONYMOUS
        );
    }
    assert_eq!(idp.discoveries(), 3);
}

#[tokio::test]
async fn a_provider_can_have_its_own_audience() {
    let logs = Logs::capture();
    let (key, other_key) = (ec_key("idp", "ES256"), ec_key("other", "ES256"));
    let gateway = Idp::start(GATEWAY, vec![key.jwk()]).await;
    let other = Idp::start("https://other.acme", vec![other_key.jwk()]).await;
    let g = granted(
        JwtProvider::builder()
            .audience(Audience::new("orders-api"))
            .provider(gateway.discovery())
            .provider(other.discovery().audience(Audience::new("other-api"))),
    );
    let claims = |sub: &str, iss: &str, aud: &str| json!({ "sub": sub, "iss": iss, "aud": aud });
    assert_eq!(
        username(&g, &key.sign(claims("alice", GATEWAY, "orders-api"))).await,
        "alice"
    );
    assert_eq!(
        username(
            &g,
            &other_key.sign(claims("bob", "https://other.acme", "other-api"))
        )
        .await,
        "bob"
    );
    assert_eq!(
        username(
            &g,
            &other_key.sign(claims("bob", "https://other.acme", "orders-api"))
        )
        .await,
        ANONYMOUS
    );
    assert!(
        logs.take()
            .contains("jwt audience invalid. expected: other-api")
    );
}

#[tokio::test]
async fn ready_once_every_provider_has_keys() {
    let key = ec_key("idp", "ES256");
    let unverified = JwtProvider::builder().unverified().build().unwrap();
    assert_eq!(unverified.ready().await, Ok(()));

    let gateway = Idp::start(GATEWAY, vec![key.jwk()]).await;
    let kubernetes = Idp::start(KUBERNETES, vec![]).await;
    let provider = JwtProvider::builder()
        .provider(gateway.discovery())
        .provider(kubernetes.discovery().skip_readiness())
        .build()
        .unwrap();
    assert_eq!(provider.ready().await, Ok(()));
    assert_eq!(
        (
            gateway.discoveries(),
            gateway.fetches(),
            kubernetes.discoveries()
        ),
        (1, 1, 0)
    );

    let down = Idp::start(GATEWAY, vec![]).await;
    down.set(|s| s.status = 503);
    let provider = JwtProvider::builder()
        .provider(down.discovery())
        .build()
        .unwrap();
    let error = provider.ready().await.unwrap_err().to_string();
    assert!(
        error.contains(&format!("{}: OpenID configuration: HTTP 503", down.url)),
        "{error}"
    );

    // Probed in a loop, no more than one fetch per cooldown.
    let empty = Idp::start("", vec![]).await;
    let provider = empty.jwks().build().unwrap();
    let skew = provider.clock().skew;
    for _ in 0..5 {
        let error = provider.ready().await.unwrap_err().to_string();
        assert!(
            error.contains("/jwks.json: no key in the JWK Set"),
            "{error}"
        );
    }
    assert_eq!(empty.fetches(), 1);
    empty.set(|s| s.status = 500);
    *skew.lock().unwrap() += MINUTE;
    let error = provider.ready().await.unwrap_err().to_string();
    assert!(error.contains("JWK Set: HTTP 500"), "{error}");
    empty.set(|s| (s.status, s.keys) = (200, vec![key.jwk()]));
    *skew.lock().unwrap() += MINUTE;
    assert_eq!(provider.ready().await, Ok(()));
}

#[tokio::test]
async fn an_unreachable_provider_says_why() {
    // A port nothing listens on.
    let free = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let provider = JwtProvider::builder()
        .jwks_uri(format!("http://{free}/jwks"))
        .build()
        .unwrap();
    let error = provider.ready().await.unwrap_err().to_string();
    assert!(error.to_lowercase().contains("refused"), "{error}");
}
