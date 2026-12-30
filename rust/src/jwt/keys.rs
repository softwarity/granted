use std::fmt;

use aws_lc_rs::hmac;
use aws_lc_rs::signature::{
    self, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use spki::SubjectPublicKeyInfoRef;

/// A signature algorithm. There is no `none`: an unsigned token is never accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Algorithm {
    HS256,
    HS384,
    HS512,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    ES512,
    EdDSA,
}
use Algorithm::*;

impl Algorithm {
    pub(super) const ASYMMETRIC: [Algorithm; 10] = [
        RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA,
    ];
    const ALL: [Algorithm; 13] = [
        HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA,
    ];

    /// The algorithm a JOSE header or a JWK names.
    pub(super) fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.to_string() == name)
    }

    pub(super) fn is_hmac(self) -> bool {
        matches!(self, HS256 | HS384 | HS512)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

pub(super) fn names(algorithms: &[Algorithm]) -> String {
    let names: Vec<String> = algorithms.iter().map(Algorithm::to_string).collect();
    names.join(", ")
}

/// What verifies a signature.
#[derive(Clone)]
pub(crate) enum Key {
    Secret(Vec<u8>),
    /// Big-endian, without leading zeros.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// The uncompressed point, and the one algorithm its curve verifies.
    Ec {
        point: Vec<u8>,
        algorithm: Algorithm,
    },
    Ed25519(Vec<u8>),
}

impl Key {
    /// The algorithms the key can verify, the one assumed for a JWK without
    /// `alg` first.
    pub(super) fn algorithms(&self) -> Vec<Algorithm> {
        match self {
            Key::Secret(_) => vec![HS256, HS384, HS512],
            Key::Rsa { .. } => vec![RS256, RS384, RS512, PS256, PS384, PS512],
            Key::Ec { algorithm, .. } => vec![*algorithm],
            Key::Ed25519(_) => vec![EdDSA],
        }
    }

    /// Whether `signature` is this key's on `message`, with `algorithm`: chosen
    /// from the key or the configuration, never from the token.
    pub(crate) fn verifies(&self, algorithm: Algorithm, message: &[u8], signature: &[u8]) -> bool {
        match (self, algorithm) {
            (Key::Secret(secret), HS256 | HS384 | HS512) => {
                let hash = match algorithm {
                    HS256 => hmac::HMAC_SHA256,
                    HS384 => hmac::HMAC_SHA384,
                    _ => hmac::HMAC_SHA512,
                };
                hmac::verify(&hmac::Key::new(hash, secret), message, signature).is_ok()
            }
            (Key::Rsa { n, e }, _) => {
                let parameters = match algorithm {
                    RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    RS384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    RS512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    PS256 => &signature::RSA_PSS_2048_8192_SHA256,
                    PS384 => &signature::RSA_PSS_2048_8192_SHA384,
                    PS512 => &signature::RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                let key = RsaPublicKeyComponents { n, e };
                key.verify(parameters, message, signature).is_ok()
            }
            (
                Key::Ec {
                    point,
                    algorithm: own,
                },
                _,
            ) if *own == algorithm => {
                let curve: &'static dyn VerificationAlgorithm = match algorithm {
                    ES256 => &signature::ECDSA_P256_SHA256_FIXED,
                    ES384 => &signature::ECDSA_P384_SHA384_FIXED,
                    _ => &signature::ECDSA_P521_SHA512_FIXED,
                };
                let key = UnparsedPublicKey::new(curve, point);
                key.verify(message, signature).is_ok()
            }
            (Key::Ed25519(key), EdDSA) => {
                let key = UnparsedPublicKey::new(&signature::ED25519, key);
                key.verify(message, signature).is_ok()
            }
            _ => false,
        }
    }

    /// A PEM public key: `PUBLIC KEY` (SPKI) or `RSA PUBLIC KEY` (PKCS#1).
    pub(super) fn from_pem(material: &str) -> Option<Self> {
        let pem = pem::parse(material).ok()?;
        match pem.tag() {
            "RSA PUBLIC KEY" => Self::from_pkcs1(pem.contents()),
            "PUBLIC KEY" => {
                let info = SubjectPublicKeyInfoRef::try_from(pem.contents()).ok()?;
                let key = info.subject_public_key.as_bytes()?;
                let parameter = || {
                    info.algorithm
                        .parameters_oid()
                        .ok()
                        .map(|oid| oid.to_string())
                };
                match info.algorithm.oid.to_string().as_str() {
                    "1.2.840.113549.1.1.1" => Self::from_pkcs1(key),
                    "1.2.840.10045.2.1" => {
                        let (algorithm, size) = match parameter()?.as_str() {
                            "1.2.840.10045.3.1.7" => (ES256, 32),
                            "1.3.132.0.34" => (ES384, 48),
                            "1.3.132.0.35" => (ES512, 66),
                            _ => return None,
                        };
                        let uncompressed = key.first() == Some(&4) && key.len() == 1 + 2 * size;
                        let point = key.to_vec();
                        uncompressed.then_some(Key::Ec { point, algorithm })
                    }
                    "1.3.101.112" if key.len() == 32 => Some(Key::Ed25519(key.to_vec())),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn from_pkcs1(der: &[u8]) -> Option<Self> {
        // SEQUENCE { INTEGER n, INTEGER e }
        let (sequence, rest) = der_value(der, 0x30)?;
        let (n, tail) = der_value(sequence, 0x02)?;
        let (e, end) = der_value(tail, 0x02)?;
        if rest.is_empty() && end.is_empty() {
            rsa_key(n, e)
        } else {
            None
        }
    }

    /// A public signature key of a JWK Set. Anything else - an encryption key, a
    /// symmetric `oct` one, which would open the door to HS256 forgeries - is
    /// `None`.
    pub(crate) fn from_jwk(jwk: &Value) -> Option<Self> {
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        let bytes = |name: &str| decode(text(name)?);
        match text("kty")? {
            "RSA" => rsa_key(&bytes("n")?, &bytes("e")?),
            "EC" => {
                let (algorithm, size): (_, usize) = match text("crv")? {
                    "P-256" => (ES256, 32),
                    "P-384" => (ES384, 48),
                    "P-521" => (ES512, 66),
                    _ => return None,
                };
                let mut point = vec![4];
                for coordinate in [bytes("x")?, bytes("y")?] {
                    // Some providers drop the leading zeros.
                    point.resize(point.len() + size.checked_sub(coordinate.len())?, 0);
                    point.extend(coordinate);
                }
                Some(Key::Ec { point, algorithm })
            }
            "OKP" if text("crv")? == "Ed25519" => {
                bytes("x").filter(|x| x.len() == 32).map(Key::Ed25519)
            }
            _ => None,
        }
    }
}

fn rsa_key(n: &[u8], e: &[u8]) -> Option<Key> {
    let trim = |number: &[u8]| -> Vec<u8> {
        number
            .iter()
            .copied()
            .skip_while(|byte| *byte == 0)
            .collect()
    };
    let (n, e) = (trim(n), trim(e));
    (!n.is_empty() && !e.is_empty()).then_some(Key::Rsa { n, e })
}

/// The content of the DER value `der` starts with, of type `tag`, and what follows.
fn der_value(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, der) = der.split_first()?;
    let (&first, der) = der.split_first()?;
    let (length, der) = if first < 0x80 {
        (usize::from(first), der)
    } else {
        let (bytes, der) = der.split_at_checked(usize::from(first & 0x7f))?;
        if bytes.is_empty() || bytes.len() > 4 {
            return None;
        }
        let length = bytes
            .iter()
            .fold(0, |length, byte| length << 8 | usize::from(*byte));
        (length, der)
    };
    if found != tag {
        return None;
    }
    der.split_at_checked(length)
}

/// base64url, padded or not.
pub(crate) fn decode(segment: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(segment.trim_end_matches('=')).ok()
}
