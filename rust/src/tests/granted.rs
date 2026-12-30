use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get as on_get, patch, post};
use futures_util::stream;

use super::support::*;
use crate::Source::{Body as InBody, Param, Query};
use crate::roles::resolve_roles;
use crate::*;

#[tokio::test]
async fn headers_give_the_caller() {
    let logs = Logs::capture();
    let g = Granted::default();
    let full = [
        ("username", "alice"),
        ("roles", r#"["ADMIN","USER"]"#),
        ("tenant", "acme"),
    ];
    let caller = caller_of(&g, get(&full)).await;
    assert_eq!(
        identity(&caller),
        ("alice", vec!["ADMIN", "USER"], Some("acme"))
    );

    let caller = caller_of(
        &g,
        get(&[("username", "bob"), ("roles", " USER , AUDITOR,")]),
    )
    .await;
    assert_eq!(caller.roles(), ["USER", "AUDITOR"]);

    let caller = caller_of(&g, get(&[])).await;
    assert_eq!(identity(&caller), (ANONYMOUS, vec![], None));
    assert!(!caller.is_authenticated());
    assert_eq!(logs.take(), "");

    let caller = caller_of(&g, get(&[("username", "bob"), ("roles", r#"["ADMIN","#)])).await;
    assert!(caller.roles().is_empty());
    let logged = logs.take();
    assert!(logged.contains("roles header is not a JSON array") && !logged.contains("ADMIN"));
}

#[tokio::test]
async fn header_names_can_change() {
    let provider = HeaderProvider::new()
        .username_header("X-User")
        .roles_header("X-Roles")
        .tenant_header("X-Tenant");
    let g = Granted::builder().provider(provider).build();
    let headers = [
        ("x-user", "carol"),
        ("x-roles", "ADMIN"),
        ("x-tenant", "globex"),
        ("username", "mallory"),
    ];
    let caller = caller_of(&g, get(&headers)).await;
    assert_eq!(identity(&caller), ("carol", vec!["ADMIN"], Some("globex")));
}

#[tokio::test]
async fn a_refusal_is_a_bare_403_and_a_log() {
    let logs = Logs::capture();
    let app = behind(Granted::default().require(has_role("ADMIN")));
    let admin = request(
        "GET",
        "/reports",
        &[("username", "alice"), ("roles", r#"["ADMIN"]"#)],
    );
    assert_eq!(status(&app, admin).await, 200);

    let bob = [("username", "bob"), ("roles", "USER"), ("tenant", "acme")];
    let (status, body) = call(&app, request("GET", "/reports", &bob)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body,
        r#"{"error":"Forbidden","message":"Forbidden resource","statusCode":403}"#
    );
    let logged = logs.take();
    let why = "GET /reports denied: hasRole(ADMIN) not met by 'bob' (roles: USER; tenant: acme)";
    assert!(logged.contains(why), "{logged}");
    assert!(
        logged.contains(r#"denied.spec="hasRole(ADMIN)""#),
        "{logged}"
    );

    call(&app, get(&[])).await;
    assert!(logs.take().contains("not met by 'anonymous' (roles: none)"));
}

#[tokio::test]
async fn require_and_middleware_combine() {
    let g = Granted::default();
    let bob = || get(&[("username", "bob"), ("roles", "USER")]);
    // No spec: open.
    assert_eq!(status(&behind(g.require([])), get(&[])).await, 200);
    // Without the middleware, the caller is read all the same, for the handler too.
    let (_, body) = call(&behind(g.require(is_authenticated())), bob()).await;
    assert!(body.contains(r#""username":"bob""#), "{body}");
    // Nested, every spec counts.
    let app = behind(g.require(has_role("ADMIN"))).layer(g.require(is_authenticated()));
    assert_eq!(status(&app, bob()).await, 403);
    // Several specs are all required.
    let app = behind(g.require([has_role("USER"), has_role("ADMIN")]));
    assert_eq!(status(&app, bob()).await, 403);
    // A route nothing covers has an anonymous caller.
    let (_, body) = call(&Router::new().fallback(whoami), bob()).await;
    assert!(body.contains(ANONYMOUS), "{body}");
}

#[tokio::test]
async fn the_caller_is_read_once_per_granted() {
    let reads = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&reads);
    let provider = provider_fn(move |_| {
        *counter.lock().unwrap() += 1;
        Principal {
            username: "alice".into(),
            ..Principal::default()
        }
    });
    let g = Granted::builder().provider(provider).build();
    let app = behind(g.require(is_authenticated())).layer(g.middleware());
    assert_eq!(status(&app, get(&[])).await, 200);
    assert_eq!(*reads.lock().unwrap(), 1);
    // Another Granted in front doesn't decide for this one.
    let app = behind(g.require(is_authenticated())).layer(Granted::default().middleware());
    assert_eq!(status(&app, get(&[])).await, 200);
    assert_eq!(*reads.lock().unwrap(), 2);
}

#[tokio::test]
async fn disabled_or_bypassed_passes_every_spec() {
    let disabled = Granted::builder().disabled(true).build();
    assert_eq!(
        status(&behind(disabled.require(is_false())), get(&[])).await,
        200
    );
    let provider = provider_fn(|_| Principal {
        username: "svc".into(),
        bypassed: true,
        ..Principal::default()
    });
    let trusted = Granted::builder().provider(provider).build();
    assert_eq!(
        status(&behind(trusted.require(is_false())), get(&[])).await,
        200
    );
}

#[tokio::test]
async fn on_denied_writes_the_refusal() {
    let seen = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&seen);
    let g = Granted::builder()
        .on_denied(move |_, denial| {
            *keep.lock().unwrap() = Some(denial.clone());
            StatusCode::NOT_FOUND.into_response()
        })
        .build();
    assert_eq!(
        status(
            &behind(g.require(has_role("ADMIN"))),
            get(&[("username", "bob")])
        )
        .await,
        404
    );
    let denial = seen.lock().unwrap().take().unwrap();
    assert_eq!(
        (denial.spec.as_str(), denial.username.as_str()),
        ("hasRole(ADMIN)", "bob")
    );
}

#[tokio::test]
async fn roles_expand_then_filter() {
    let strings = |roles: &[&str]| roles.iter().map(|r| r.to_string()).collect::<Vec<_>>();
    let cycle = HashMap::from([
        ("ADMIN".to_owned(), strings(&["MANAGER"])),
        ("MANAGER".to_owned(), strings(&["USER"])),
        ("USER".to_owned(), strings(&["ADMIN"])),
    ]);
    assert_eq!(
        resolve_roles(strings(&["ADMIN"]), &cycle, None),
        ["ADMIN", "MANAGER", "USER"]
    );
    let known = HashSet::from_iter(strings(&["USER", "ADMIN"]));
    let roles = strings(&["ADMIN", "billing:READ", "ADMIN"]);
    assert_eq!(
        resolve_roles(roles, &cycle, Some(&known)),
        ["ADMIN", "USER"]
    );

    // The ones the specs and the handler see.
    let g = Granted::builder()
        .role_hierarchy([("ADMIN", ["USER"])])
        .known_roles(["ADMIN", "USER"])
        .build();
    let alice = get(&[
        ("username", "alice"),
        ("roles", r#"["ADMIN","other:ROLE"]"#),
    ]);
    let (status, body) = call(&behind(g.require(has_role("USER"))), alice).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(r#""roles":["ADMIN","USER"]"#), "{body}");
}

#[test]
fn specs_name_themselves_like_the_other_implementations() {
    let spec = or([
        has_role("A"),
        and([is_authenticated(), not(has_role("B"))]),
        is_true(),
        is_false(),
        is_user(Param, "id"),
        is_tenant(InBody, "customer.tenant"),
        has_claim::<String>("x"),
        has_claims::<i64>("y"),
    ]);
    assert_eq!(
        spec.id(),
        "or(hasRole(A),and(isAuthenticated(),not(hasRole(B))),isTrue(),isFalse(),isUser(Param, id),isTenant(Body, customer.tenant),hasClaim(x),hasClaims(y))"
    );
}

#[tokio::test]
async fn specs_combine() {
    let g = Granted::default();
    let admin = [("username", "alice"), ("roles", "ADMIN")];
    type Case<'a> = (Spec, &'a [(&'a str, &'a str)], u16);
    let cases: [Case; 8] = [
        (is_authenticated(), &admin, 200),
        (is_authenticated(), &[], 403),
        (and([is_authenticated(), has_role("ADMIN")]), &admin, 200),
        (and([is_authenticated(), has_role("USER")]), &admin, 403),
        (or([has_role("USER"), has_role("ADMIN")]), &admin, 200),
        (or([]), &admin, 403),
        (and([]), &[], 200),
        (not(has_role("ADMIN")), &admin, 403),
    ];
    for (spec, headers, expected) in cases {
        let id = spec.id().to_owned();
        assert_eq!(
            status(&behind(g.require(spec)), get(headers)).await,
            expected,
            "{id}"
        );
    }
}

fn json(uri: &str, headers: &[(&str, &str)], body: impl Into<Body>) -> Request {
    let mut request = request("POST", uri, headers);
    *request.body_mut() = body.into();
    request
}

#[tokio::test]
async fn is_user_compares_the_caller_with_the_request() {
    let g = Granted::default();
    let app = Router::new()
        .route(
            "/users/{id}",
            patch(whoami).layer(g.require(is_user(Param, "id"))),
        )
        .route(
            "/orders",
            on_get(whoami).layer(g.require(is_user(Query, "customer"))),
        )
        // The rule read the body: the handler still gets it whole.
        .route(
            "/orders",
            post(|body: Bytes| async move { body })
                .layer(g.require(is_user(InBody, "customer.id"))),
        );
    let alice = [("username", "alice b")];
    for (method, uri, expected) in [
        ("PATCH", "/users/alice%20b", 200),
        ("PATCH", "/users/bob", 403),
        ("GET", "/orders?customer=alice+b&customer=bob", 200),
        ("GET", "/orders?customer=bob&customer=alice+b", 403),
        ("GET", "/orders", 403),
    ] {
        assert_eq!(
            status(&app, request(method, uri, &alice)).await,
            expected,
            "{method} {uri}"
        );
    }
    let own = r#"{"customer":{"id":"alice b"}}"#;
    // In several chunks, as a network gives it.
    let chunks = own
        .as_bytes()
        .chunks(5)
        .map(|c| Ok::<_, std::io::Error>(Bytes::from_static(c)));
    let chunked = Body::from_stream(stream::iter(chunks.collect::<Vec<_>>()));
    assert_eq!(
        call(&app, json("/orders", &alice, chunked)).await,
        (StatusCode::OK, own.to_owned())
    );
    for refused in [
        r#"{"customer":{"id":"bob"}}"#,
        r#"{"customer":"alice b"}"#,
        "not json",
        "",
    ] {
        assert_eq!(
            status(&app, json("/orders", &alice, refused)).await,
            403,
            "{refused}"
        );
    }
}

#[tokio::test]
async fn a_body_too_large_for_a_rule_still_reaches_the_handler_whole() {
    let g = Granted::default();
    let large = format!(r#"{{"id":"alice","pad":"{}"}}"#, "x".repeat(3 << 20));
    let echo = post(|body: Body| async move { body });
    let app = |spec| Router::new().route("/", echo.clone().layer(g.require(spec)));
    let alice = [("username", "alice")];
    let chunks = || {
        let chunks: Vec<_> = large
            .as_bytes()
            .chunks(64 << 10)
            .map(Bytes::copy_from_slice)
            .collect();
        Body::from_stream(stream::iter(
            chunks.into_iter().map(Ok::<_, std::io::Error>),
        ))
    };
    let rule = is_user(InBody, "id");
    assert_eq!(
        status(&app(rule.clone()), json("/", &alice, chunks())).await,
        403
    );
    let (status, body) = call(
        &app(or([rule, is_authenticated()])),
        json("/", &alice, chunks()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body == large, "{} bytes of {}", body.len(), large.len());
}

#[tokio::test]
async fn is_tenant_refuses_a_caller_without_a_tenant() {
    let layer = Granted::default().require(is_tenant(Param, "tenant"));
    let app = Router::new().route("/tenants/{tenant}/invoices", post(whoami).layer(layer));
    for (tenant, expected) in [("acme", 200), ("globex", 403), ("", 403)] {
        let headers = [("username", "alice"), ("tenant", tenant)];
        assert_eq!(
            status(&app, request("POST", "/tenants/acme/invoices", &headers)).await,
            expected,
            "{tenant}"
        );
    }
}

#[tokio::test]
async fn a_spec_can_be_written_by_hand() {
    let g = Granted::default();
    let small = Spec::new("isSmall()", |r, _| {
        r.body()
            .and_then(|b| b["amount"].as_u64())
            .is_some_and(|n| n < 100)
    })
    .reading_body();
    let app = Router::new().route("/", post(whoami).layer(g.require(not(not(small)))));
    assert_eq!(status(&app, json("/", &[], r#"{"amount":99}"#)).await, 200);
    assert_eq!(status(&app, json("/", &[], r#"{"amount":100}"#)).await, 403);
}
