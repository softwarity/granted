use serde_json::{Value, json};

use super::support::*;
use crate::roles::resolve_path;
use crate::*;

/// A provider whose claims are already typed, as a verified JWT's are.
fn typed(claims: Value) -> Granted {
    let provider = provider_fn(move |_| {
        let claims = claims.clone();
        Principal {
            username: "alice".into(),
            claims: Claims::new(move |name| resolve_path(&claims, name).cloned()),
            ..Principal::default()
        }
    });
    Granted::builder().provider(provider).build()
}

#[tokio::test]
async fn typed_values_convert() {
    let logs = Logs::capture();
    let claims = json!({
        "territories": ["FR", "GP"], "single": "FR", "maxAmount": 5000.0, "codes": [1, 2.0],
        "auditor": true, "realm_access": { "territories": ["MQ"] }, "asStrings": ["1", 2],
        "stringAmount": "5000", "flag": "false", "nothing": null, "big": u64::MAX, "exact": 9007199254740993_i64,
    });
    let c = caller_of(&typed(claims), get(&[])).await;
    assert_eq!(c.claims::<String>("territories"), ["FR", "GP"]);
    assert_eq!(c.claims::<String>("single"), ["FR"]);
    assert_eq!(c.claim::<f64>("maxAmount"), Some(5000.0));
    assert_eq!(c.claim::<i32>("maxAmount"), Some(5000));
    assert_eq!(c.claims::<i64>("codes"), [1, 2]);
    assert_eq!(c.claim::<bool>("auditor"), Some(true));
    assert_eq!(c.raw_claim("realm_access.territories"), Some(json!(["MQ"])));
    assert_eq!(c.claims::<u32>("asStrings"), [1, 2]);
    assert_eq!(c.claim::<i64>("stringAmount"), Some(5000));
    assert_eq!(c.claim::<bool>("flag"), Some(false));
    assert_eq!(c.claim::<u64>("big"), Some(u64::MAX));
    assert_eq!(c.claim::<i64>("exact"), Some(9007199254740993));
    for missing in ["missing", "nothing", "territories.x", ""] {
        assert_eq!(c.claim::<f64>(missing), None);
        assert!(c.claims::<String>(missing).is_empty());
    }
    assert_eq!(logs.take(), "");
}

#[tokio::test]
async fn the_wrong_type_is_ignored_with_a_warning_that_never_shows_it() {
    let logs = Logs::capture();
    let claims = json!({
        "wrong": [41, 42], "amountText": "a-lot", "yes": "yes", "half": 42.5, "territories": ["FR"],
        "negative": -41, "mixed": ["FR", 42, "GP"], "numbers": [1, "two", 3],
    });
    let c = caller_of(&typed(claims), get(&[])).await;
    assert!(c.claims::<String>("wrong").is_empty());
    assert_eq!(c.claim::<f64>("amountText"), None);
    assert_eq!(c.claim::<bool>("yes"), None);
    assert_eq!(c.claim::<i64>("half"), None);
    assert_eq!(c.claim::<u32>("negative"), None);
    assert_eq!(c.claim::<String>("territories"), None);
    assert_eq!(c.claims::<String>("mixed"), ["FR", "GP"]);
    assert_eq!(c.claims::<i32>("numbers"), [1, 3]);
    let logged = logs.take();
    for expected in [
        "claim 'wrong' is not of the expected type (string[]): ignored",
        "claim 'amountText' is not of the expected type (number): ignored",
        "claim 'yes' is not of the expected type (boolean): ignored",
        "claim 'territories' is not of the expected type (string): ignored",
        "claim 'mixed': 1 element(s) not of the expected type (string) ignored",
        "claim 'numbers': 1 element(s) not of the expected type (number) ignored",
    ] {
        assert!(logged.contains(expected), "{expected} in {logged}");
    }
    for value in ["a-lot", "41", "42", "two"] {
        assert!(!logged.contains(value), "{value} in {logged}");
    }
}

#[tokio::test]
async fn headers_are_parsed() {
    let logs = Logs::capture();
    let g = Granted::default();
    for list in [r#"["FR","GP"]"#, "FR, GP", " FR,GP , "] {
        let c = caller_of(&g, get(&[("territories", list)])).await;
        assert_eq!(c.claims::<String>("territories"), ["FR", "GP"], "{list}");
    }
    let headers = [
        ("maxAmount", "5000"),
        ("auditor", "false"),
        ("bad", "a-lot"),
        ("one", "1"),
        ("codes", "1, two"),
        ("inf", "inf"),
    ];
    let c = caller_of(&g, get(&headers)).await;
    assert_eq!(c.claim::<i32>("maxAmount"), Some(5000));
    assert_eq!(c.claim::<bool>("auditor"), Some(false));
    assert_eq!(c.claim::<f64>("bad"), None);
    assert_eq!(c.claim::<f64>("inf"), None);
    assert_eq!(c.claim::<bool>("one"), None);
    assert_eq!(c.claims::<i32>("codes"), [1]);
    logs.take();
    let c = caller_of(&g, get(&[("territories", r#"["FR","#), ("empty", "")])).await;
    assert!(c.claims::<String>("empty").is_empty());
    assert_eq!(logs.take(), "");
    assert!(c.claims::<String>("territories").is_empty());
    assert!(
        logs.take()
            .contains("claim 'territories' is not of the expected type (string[]): ignored")
    );
}

#[tokio::test]
async fn has_claims_requires_them() {
    let rule = || {
        [
            has_claims::<String>("territories"),
            has_claim::<i32>("maxAmount"),
        ]
    };
    let app = behind(Granted::default().require(rule()));
    assert_eq!(
        status(&app, get(&[("territories", "FR"), ("maxAmount", "5000")])).await,
        200
    );
    assert_eq!(status(&app, get(&[("maxAmount", "5000")])).await, 403);
    assert_eq!(
        status(&app, get(&[("territories", "FR"), ("maxAmount", "a-lot")])).await,
        403
    );
    let g = typed(json!({ "partial": ["FR", 42], "none": [42] }));
    assert_eq!(
        status(
            &behind(g.require(has_claims::<String>("partial"))),
            get(&[])
        )
        .await,
        200
    );
    assert_eq!(
        status(&behind(g.require(has_claims::<String>("none"))), get(&[])).await,
        403
    );
}
