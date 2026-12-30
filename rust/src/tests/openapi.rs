use serde_json::json;

use crate::Source::Param;
use crate::*;

/// The cases of nestjs-granted's OpenAPI tests.
#[test]
fn a_rule_reads_the_same_in_every_implementation() {
    let (a, u) = (|| has_role("ADMIN"), || has_role("USER"));
    let nested = or([a(), and([has_role("MANAGER"), has_role("AUDIT")])]);
    let cases = [
        (
            vec![u()],
            json!([{"bearer": ["USER"]}]),
            Some("hasRole(USER)"),
        ),
        (
            vec![nested, u()],
            json!([{"bearer": ["ADMIN", "USER"]}, {"bearer": ["MANAGER", "AUDIT", "USER"]}]),
            Some("(hasRole(ADMIN) or (hasRole(MANAGER) and hasRole(AUDIT))) and hasRole(USER)"),
        ),
        (
            vec![or([a(), is_user(Param, "id")])],
            json!([{"bearer": ["ADMIN"]}, {"bearer": []}]),
            Some("hasRole(ADMIN) or isUser(Param, id)"),
        ),
        (
            vec![is_authenticated(), not(has_role("GUEST"))],
            json!([{"bearer": []}]),
            Some("isAuthenticated() and not(hasRole(GUEST))"),
        ),
        (
            vec![not(or([has_role("GUEST"), has_role("BANNED")]))],
            json!([{"bearer": []}]),
            Some("not(hasRole(GUEST) or hasRole(BANNED))"),
        ),
        (vec![is_true()], json!([{}]), None),
        (
            vec![or([a(), is_true()])],
            json!([{"bearer": ["ADMIN"]}, {}]),
            None,
        ),
        (vec![is_false()], json!(null), Some("isFalse()")),
        (
            vec![Spec::new("isWeekday()", |_, _| true)],
            json!([{"bearer": []}]),
            Some("isWeekday()"),
        ),
        (
            vec![or([
                a(),
                a(),
                is_authenticated(),
                is_tenant(Param, "tenant"),
            ])],
            json!([{"bearer": ["ADMIN"]}, {"bearer": []}]),
            Some(
                "hasRole(ADMIN) or hasRole(ADMIN) or isAuthenticated() or isTenant(Param, tenant)",
            ),
        ),
        (vec![], json!([{}]), None),
    ];
    for (specs, security, forbidden) in cases {
        let d = describe("bearer", &specs);
        assert_eq!(json!(d.security), security, "{specs:?}");
        assert_eq!(
            d.forbidden,
            forbidden.map(|rule| format!("Forbidden unless: {rule}"))
        );
    }
    assert_eq!(
        json!(describe("jwt", &[a()]).security),
        json!([{"jwt": ["ADMIN"]}])
    );
}
