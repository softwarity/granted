use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::support::*;
use crate::Algorithm::*;
use crate::*;

/// A signing key and what the identity provider publishes for it.
pub enum Private {
    Rsa(RsaKeyPair),
    Ec(EcdsaKeyPair, usize),
    Ed(Ed25519KeyPair),
}

pub struct TestKey {
    pub kid: &'static str,
    pub alg: &'static str,
    pub private: Private,
}

pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn rsa_key(kid: &'static str) -> TestKey {
    let private = Private::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
    TestKey {
        kid,
        alg: "RS256",
        private,
    }
}

pub fn ec_key(kid: &'static str, alg: &'static str) -> TestKey {
    let (curve, size) = match alg {
        "ES256" => (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, 32),
        "ES384" => (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, 48),
        _ => (&signature::ECDSA_P521_SHA512_FIXED_SIGNING, 66),
    };
    TestKey {
        kid,
        alg,
        private: Private::Ec(EcdsaKeyPair::generate(curve).unwrap(), size),
    }
}

pub fn ed_key(kid: &'static str) -> TestKey {
    TestKey {
        kid,
        alg: "EdDSA",
        private: Private::Ed(Ed25519KeyPair::generate().unwrap()),
    }
}

impl TestKey {
    /// The key as a JWK Set publishes it.
    pub fn jwk(&self) -> Value {
        let mut jwk = match &self.private {
            Private::Rsa(key) => {
                let public = key.public_key();
                let (n, e) = (public.modulus(), public.exponent());
                json!({ "kty": "RSA", "n": b64(n.big_endian_without_leading_zero()), "e": b64(e.big_endian_without_leading_zero()) })
            }
            Private::Ec(key, size) => {
                let point = key.public_key().as_ref();
                let crv = match size {
                    32 => "P-256",
                    48 => "P-384",
                    _ => "P-521",
                };
                json!({ "kty": "EC", "crv": crv, "x": b64(&point[1..=*size]), "y": b64(&point[size + 1..]) })
            }
            Private::Ed(key) => {
                json!({ "kty": "OKP", "crv": "Ed25519", "x": b64(key.public_key()) })
            }
        };
        jwk["kid"] = self.kid.into();
        jwk["use"] = "sig".into();
        jwk["alg"] = self.alg.into();
        jwk
    }

    /// The same key published without `alg`, as Microsoft Entra ID does.
    pub fn jwk_without_alg(&self) -> Value {
        let mut jwk = self.jwk();
        jwk.as_object_mut().unwrap().remove("alg");
        jwk
    }

    pub fn pem(&self) -> String {
        let der = match &self.private {
            Private::Rsa(key) => {
                AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(key.public_key())
                    .unwrap()
                    .as_ref()
                    .to_vec()
            }
            Private::Ec(key, _) => {
                AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(key.public_key())
                    .unwrap()
                    .as_ref()
                    .to_vec()
            }
            Private::Ed(key) => {
                // SubjectPublicKeyInfo of RFC 8410: a fixed prefix, then the key.
                let mut der = vec![
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                ];
                der.extend(key.public_key().as_ref());
                der
            }
        };
        pem::encode(&pem::Pem::new("PUBLIC KEY", der))
    }

    /// Signed with the key's own algorithm and kid.
    pub fn sign(&self, claims: Value) -> String {
        self.sign_as(self.alg, self.kid, claims)
    }

    pub fn sign_as(&self, alg: &str, kid: &str, claims: Value) -> String {
        let input = input(alg, kid, &claims);
        let random = SystemRandom::new();
        let signature = match &self.private {
            Private::Rsa(key) => {
                let padding: &'static dyn signature::RsaEncoding = match alg {
                    "RS256" => &signature::RSA_PKCS1_SHA256,
                    "RS384" => &signature::RSA_PKCS1_SHA384,
                    "RS512" => &signature::RSA_PKCS1_SHA512,
                    "PS256" => &signature::RSA_PSS_SHA256,
                    "PS384" => &signature::RSA_PSS_SHA384,
                    _ => &signature::RSA_PSS_SHA512,
                };
                let mut out = vec![0; key.public_modulus_len()];
                key.sign(padding, &random, input.as_bytes(), &mut out)
                    .unwrap();
                out
            }
            Private::Ec(key, _) => key
                .sign(&random, input.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec(),
            Private::Ed(key) => key.sign(input.as_bytes()).as_ref().to_vec(),
        };
        format!("{input}.{}", b64(signature))
    }
}

fn input(alg: &str, kid: &str, claims: &Value) -> String {
    let mut header = json!({ "alg": alg, "typ": "JWT" });
    if !kid.is_empty() {
        header["kid"] = kid.into();
    }
    format!("{}.{}", b64(header.to_string()), b64(claims.to_string()))
}

pub fn hs256(secret: &[u8], kid: &str, claims: Value) -> String {
    let input = input("HS256", kid, &claims);
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), input.as_bytes());
    format!("{input}.{}", b64(tag))
}

pub fn unsigned(kid: &str, claims: Value) -> String {
    format!("{}.", input("none", kid, &claims))
}

pub fn granted(provider: JwtProviderBuilder) -> Granted {
    Granted::builder()
        .provider(provider.build().unwrap())
        .build()
}

pub fn bearer(token: &str) -> axum::extract::Request {
    get(&[("authorization", &format!("Bearer {token}"))])
}

pub async fn username(g: &Granted, token: &str) -> String {
    caller_of(g, bearer(token)).await.username().to_owned()
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn alice() -> Value {
    json!({ "sub": "alice" })
}

/// The examples of RFC 7515 (appendix A.1 to A.4) and RFC 8037 (A.4): signatures
/// this library's crypto didn't make.
#[test]
fn the_rfcs_own_signatures_verify() {
    use crate::jwt::keys_for_tests::{Key, decode};
    let vectors: Value = serde_json::from_str(include_str!("rfc.json")).unwrap();
    for (alg, vector) in vectors.as_object().unwrap() {
        let algorithm = [HS256, RS256, ES256, ES512, EdDSA]
            .into_iter()
            .find(|a| a.to_string() == *alg)
            .unwrap();
        let key = match vector["jwk"]["k"].as_str() {
            Some(secret) => Key::Secret(decode(secret).unwrap()),
            None => Key::from_jwk(&vector["jwk"]).unwrap(),
        };
        let (signed, signature) = vector["token"].as_str().unwrap().rsplit_once('.').unwrap();
        let mut signature = decode(signature).unwrap();
        assert!(
            key.verifies(algorithm, signed.as_bytes(), &signature),
            "{alg}"
        );
        signature[10] ^= 1;
        assert!(
            !key.verifies(algorithm, signed.as_bytes(), &signature),
            "{alg}, tampered"
        );
    }
}

#[tokio::test]
async fn a_pem_key_verifies_every_algorithm_of_its_type() {
    let ec = ec_key("", "ES256");
    let g = granted(JwtProvider::builder().key(ec.pem()));
    let caller = caller_of(
        &g,
        bearer(&ec.sign(json!({ "sub": "alice", "roles": ["ADMIN"], "tenant": "acme" }))),
    )
    .await;
    assert_eq!(identity(&caller), ("alice", vec!["ADMIN"], Some("acme")));

    let rsa = rsa_key("");
    let (p384, p521, ed) = (ec_key("", "ES384"), ec_key("", "ES512"), ed_key(""));
    for (key, alg) in [
        (&rsa, RS256),
        (&rsa, RS384),
        (&rsa, RS512),
        (&rsa, PS256),
        (&rsa, PS384),
        (&rsa, PS512),
        (&ec, ES256),
        (&p384, ES384),
        (&p521, ES512),
        (&ed, EdDSA),
    ] {
        let g = granted(JwtProvider::builder().key(key.pem()).algorithms([alg]));
        assert_eq!(
            username(&g, &key.sign_as(&alg.to_string(), "", alice())).await,
            "alice",
            "{alg}"
        );
    }
}

#[tokio::test]
async fn a_pkcs1_key_and_a_key_file_work() {
    let key = rsa_key("");
    let Private::Rsa(pair) = &key.private else {
        unreachable!()
    };
    let pem = pem::encode(&pem::Pem::new("RSA PUBLIC KEY", pair.public_key().as_ref()));
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(pem.as_bytes()).unwrap();
    let g = granted(
        JwtProvider::builder()
            .key_file(file.path())
            .algorithms([RS256]),
    );
    assert_eq!(username(&g, &key.sign(alice())).await, "alice");
}

#[tokio::test]
async fn only_the_configured_algorithms_and_key_verify() {
    let logs = Logs::capture();
    let rsa = rsa_key("");
    let g = granted(JwtProvider::builder().key(rsa.pem()).algorithms([RS256]));
    // Each of these would verify if the token's `alg` were trusted.
    for token in [
        rsa.sign_as("RS384", "", alice()),
        hs256(rsa.pem().as_bytes(), "", alice()),
        unsigned("", alice()),
    ] {
        assert_eq!(username(&g, &token).await, ANONYMOUS);
        assert!(
            logs.take()
                .contains("JWT verification failed (RS256): invalid algorithm")
        );
    }
    let forged = rsa_key("").sign(json!({ "sub": "mallory" }));
    assert_eq!(username(&g, &forged).await, ANONYMOUS);
    let logged = logs.take();
    assert!(
        logged.contains("invalid signature") && !logged.contains(&forged),
        "{logged}"
    );
    // The payload of one token under the signature of another.
    let (_, signature) = forged.rsplit_once('.').unwrap();
    let genuine = rsa.sign(alice());
    let (signed, _) = genuine.rsplit_once('.').unwrap();
    assert_eq!(
        username(&g, &format!("{signed}.{signature}")).await,
        ANONYMOUS
    );
    logs.take();
    for malformed in ["not.a-token", "a.b.c.d", "a.b.c", "x"] {
        assert_eq!(username(&g, malformed).await, ANONYMOUS);
        assert!(logs.take().contains("jwt malformed"), "{malformed}");
    }
}

#[tokio::test]
async fn a_critical_extension_is_refused() {
    let ec = ec_key("", "ES256");
    let Private::Ec(pair, _) = &ec.private else {
        unreachable!()
    };
    let g = granted(JwtProvider::builder().key(ec.pem()));
    let input = format!(
        "{}.{}",
        b64(r#"{"alg":"ES256","crit":["exp"],"exp":1}"#),
        b64(alice().to_string())
    );
    let signature = pair.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    assert_eq!(
        username(&g, &format!("{input}.{}", b64(signature))).await,
        ANONYMOUS
    );
}

#[tokio::test]
async fn hs256_verifies_with_a_shared_secret() {
    let g = granted(
        JwtProvider::builder()
            .key("test-secret")
            .algorithms([HS256]),
    );
    assert_eq!(
        username(&g, &hs256(b"test-secret", "", alice())).await,
        "alice"
    );
    assert_eq!(username(&g, &hs256(b"other", "", alice())).await, ANONYMOUS);
}

#[tokio::test]
async fn dates_are_checked() {
    let logs = Logs::capture();
    let ec = ec_key("", "ES256");
    let g = granted(JwtProvider::builder().key(ec.pem()));
    let valid = json!({ "sub": "alice", "nbf": now() - 60, "exp": now() + 60 });
    assert_eq!(username(&g, &ec.sign(valid)).await, "alice");
    for (claims, why) in [
        (json!({ "sub": "alice", "exp": now() - 60 }), "jwt expired"),
        (
            json!({ "sub": "alice", "nbf": now() + 600 }),
            "jwt not active",
        ),
        (
            json!({ "sub": "alice", "exp": "never" }),
            "invalid exp value",
        ),
        (json!({ "sub": "alice", "nbf": null }), "invalid nbf value"),
    ] {
        assert_eq!(username(&g, &ec.sign(claims)).await, ANONYMOUS);
        assert!(logs.take().contains(why), "{why}");
    }
}

#[tokio::test]
async fn issuer_and_audience_are_checked_when_set() {
    let logs = Logs::capture();
    let ec = ec_key("", "ES256");
    let builder = JwtProvider::builder().key(ec.pem());
    let claims = json!({ "sub": "alice", "iss": "https://gateway.acme", "aud": ["billing-api", "orders-api"] });
    assert_eq!(
        username(&granted(builder.clone()), &ec.sign(claims.clone())).await,
        "alice"
    );

    let audience = Audience::default().matching(Regex::new("^orders-").unwrap());
    let g = granted(
        builder
            .issuer("https://idp.acme")
            .issuer("https://gateway.acme")
            .audience(audience),
    );
    assert_eq!(username(&g, &ec.sign(claims.clone())).await, "alice");
    for (claim, value, why) in [
        (
            "iss",
            json!("https://evil.example"),
            "jwt issuer invalid. expected: https://idp.acme,https://gateway.acme",
        ),
        (
            "aud",
            json!("billing-api"),
            "jwt audience invalid. expected: /^orders-/",
        ),
        ("aud", json!(null), "jwt audience invalid"),
    ] {
        let mut claims = claims.clone();
        claims[claim] = value;
        assert_eq!(username(&g, &ec.sign(claims)).await, ANONYMOUS);
        assert!(logs.take().contains(why), "{why}");
    }
}

#[tokio::test]
async fn the_identity_headers_are_never_read() {
    let ec = ec_key("", "ES256");
    let g = granted(JwtProvider::builder().key(ec.pem()));
    let authorization = format!("Bearer {}", ec.sign(alice()));
    let forged = [
        ("username", "mallory"),
        ("roles", r#"["ADMIN"]"#),
        ("tenant", "globex"),
        ("territories", "FR"),
    ];
    let mut headers = forged.to_vec();
    headers.push(("authorization", &authorization));
    let caller = caller_of(&g, get(&headers)).await;
    assert_eq!(identity(&caller), ("alice", vec![], None));
    assert!(caller.claims::<String>("territories").is_empty());
    assert_eq!(
        identity(&caller_of(&g, get(&forged)).await),
        (ANONYMOUS, vec![], None)
    );
}

#[tokio::test]
async fn claims_map_to_the_identity() {
    let ec = ec_key("", "ES256");
    let g = granted(
        JwtProvider::builder()
            .key(ec.pem())
            .claims(ClaimMapping::KEYCLOAK),
    );
    let token = ec.sign(json!({ "sub": "f81d4fae", "preferred_username": "alice", "realm_access": { "roles": ["admin"], "territories": ["FR", "GP"] }, "tenant": "acme" }));
    let caller = caller_of(&g, bearer(&token)).await;
    assert_eq!(identity(&caller), ("alice", vec!["admin"], Some("acme")));
    assert_eq!(
        caller.claims::<String>("realm_access.territories"),
        ["FR", "GP"]
    );

    let mapping = ClaimMapping {
        tenant: "tid".into(),
        ..ClaimMapping::default()
    };
    let g = granted(JwtProvider::builder().key(ec.pem()).claims(mapping));
    for roles in [
        json!("ADMIN, USER"),
        json!(r#"["ADMIN","USER"]"#),
        json!(["ADMIN", 42, "USER"]),
    ] {
        let caller = caller_of(
            &g,
            bearer(&ec.sign(json!({ "sub": "alice", "roles": roles, "tid": "contoso" }))),
        )
        .await;
        assert_eq!(
            identity(&caller),
            ("alice", vec!["ADMIN", "USER"], Some("contoso"))
        );
    }
}

#[tokio::test]
async fn unverified_reads_the_claims() {
    let g = granted(JwtProvider::builder().unverified());
    assert_eq!(username(&g, &unsigned("", alice())).await, "alice");
}

#[test]
fn a_wrong_configuration_is_refused() {
    let key = ec_key("", "ES256").pem();
    let rsa = rsa_key("").pem();
    let b = JwtProvider::builder;
    let idp = || OpenIdProvider::discovery("http://idp");
    for (builder, why) in [
        (b(), "no key to verify tokens with"),
        (b().issuer("x").unverified(), "need a key"),
        (b().audience(Audience::new("api")), "need a key"),
        (b().key(&key).unverified(), "unverified cannot be combined"),
        (b().key(&key).key_file("x"), "given twice"),
        (
            b().key(&key).jwks_uri("http://idp/jwks"),
            "cannot be combined with key",
        ),
        (b().key(&key).provider(idp()), "cannot be combined with key"),
        (
            b().issuer("x").provider(idp()),
            "issuer applies to jwks_uri only",
        ),
        (
            b().jwks_uri("http://a/jwks").provider(idp()),
            "jwks_uri needs an issuer",
        ),
        (
            b().provider(OpenIdProvider::discovery("")),
            "needs a discovery uri",
        ),
        (
            b().provider(OpenIdProvider::issuer("x", "")),
            "needs a discovery uri",
        ),
        (b().provider(idp().bypass("")), "bypass takes a sub pattern"),
        (b().key(&key).algorithms([]), "empty list"),
        (
            b().jwks_uri("http://idp/jwks").algorithms([HS256]),
            "HS256 cannot be used with a JWK Set",
        ),
        (b().key("secret").algorithms([HS256, RS256]), "mixes HS*"),
        (b().key("").algorithms([HS256]), "secret is empty"),
        (b().key("secret"), "not a PEM public key"),
        (b().key(&rsa), "can't verify ES256"),
        (b().key_file("/nonexistent/key.pem"), "key_file"),
    ] {
        let error = builder.build().unwrap_err().to_string();
        assert!(error.contains(why), "{why}: {error}");
    }
}
