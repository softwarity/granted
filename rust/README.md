# granted (Rust)

**Decide, route by route, who may call your axum service.** Put
`granted.require(...)` on a route: only the callers satisfying every spec reach
the handler, the others get a `403`. Handlers take the `Caller` as an argument:
username, roles, tenant, and any other claim.

It doesn't log anyone in: something in front of your service - a gateway, an
identity provider - has authenticated the caller and passes the identity on, as
HTTP headers or as a signed JWT. The NestJS, Quarkus and Go implementations of
[granted](https://github.com/softwarity/granted) read the caller and decide the
same way.

```bash
cargo add granted
```

axum 0.8, Rust 1.88 or later. The JWT provider is the `jwt` feature, on by
default; `default-features = false` leaves out its crypto and its HTTP client
when a gateway sends headers.

## Getting started

```rust
use axum::{Router, routing::get};
use granted::{Caller, Granted, has_role};

async fn reports() -> &'static str {
    "for the admins"
}

async fn me(caller: Caller) -> String {
    format!("{} {:?}", caller.username(), caller.roles())
}

fn app() -> Router {
    let granted = Granted::default(); // the caller from the username, roles and tenant headers
    Router::new()
        .route("/reports", get(reports).layer(granted.require(has_role("ADMIN"))))
        .route("/me", get(me)) // no require: open
        .layer(granted.middleware())
}
```

`middleware` reads the caller of every request. `require` checks a route;
without the middleware around, it reads the caller itself. Both are plain
[tower](https://docs.rs/tower) layers.

## Protect your routes

| Spec | Passes when |
|---|---|
| `has_role("ADMIN")` | the caller holds the role, after the [hierarchy](#roles) |
| `is_authenticated()` | something identified the caller |
| `is_user(Param, "id")` | the request names the caller: `PATCH /users/{id}` |
| `is_tenant(Param, "tenant")` | the request names the caller's tenant; a caller without one is refused |
| `has_claim::<i64>("maxAmount")`, `has_claims::<String>("territories")` | the caller has the claim, of that type |
| `and([...])`, `or([...])`, `not(...)`, `is_true()`, `is_false()` | they combine |

`is_user` and `is_tenant` read a path parameter (`Source::Param`), a query
parameter (`Source::Query`) or a field of a JSON body by dotted path
(`Source::Body`, `"customer.id"`: the handler still reads the body whole).

```rust
use axum::{Router, routing::get};
use granted::{Granted, Source::Param, has_role, is_user, or};

async fn orders() {}

fn app(granted: Granted) -> Router {
    let rule = or([has_role("ADMIN"), is_user(Param, "user")]);
    Router::new().route("/orders/{user}", get(orders).layer(granted.require(rule)))
}
```

`require` takes one spec, or a list that must all pass. Write your own:

```rust
use granted::Spec;

fn has_scope(scope: &'static str) -> Spec {
    // The id names the rule in the refusal.
    Spec::new(format!("hasScope({scope})"), move |_request, caller| {
        caller.claims::<String>("scope").iter().any(|held| held == scope)
    })
}
```

### Why did a request get a 403?

The caller gets a bare `403`,
`{"error":"Forbidden","message":"Forbidden resource","statusCode":403}`, with
nothing about your rules. The reason is logged through
[tracing](https://docs.rs/tracing), with its fields (`denied.spec`,
`denied.username`, `denied.roles`, `denied.tenant`):

```text
GET /reports denied: hasRole(ADMIN) not met by 'bob' (roles: USER; tenant: acme)
```

`Granted::builder().on_denied(...)` writes the refusal your way; the reason is
logged first either way.

## Read the caller

| `Caller` | Gives |
|---|---|
| `username()` | `"anonymous"` when nothing identified the caller |
| `roles()`, `has_role(role)` | after the hierarchy and the known roles |
| `tenant()` | an `Option` |
| `claims::<T>(name)` | a list claim, empty when missing |
| `claim::<T>(name)` | one value, `None` when missing or of another type |
| `raw_claim(name)` | the value as found |

`T` is `String`, `bool`, `i32`, `i64`, `u32`, `u64` or `f64`.

Roles decide *which actions* a caller may take; claims scope *which data*:

```rust
use granted::Caller;

async fn orders(caller: Caller) -> String {
    let territories: Vec<String> = caller.claims("territories");
    // SELECT * FROM orders WHERE territory = ANY($1)
    format!("the orders of {territories:?}")
}
```

The value comes from the same place as the rest of the identity: a claim of the
**verified** JWT (dotted paths for nested claims, `realm_access.territories`), or
the header of that name with the header provider - never from a header when the
identity comes from a JWT.

- **Strings are parsed.** Headers only carry strings: a list is a JSON array (`["FR","GP"]`) or a comma-separated list (`FR, GP`); numbers and booleans convert strictly (`"5000"`, `"true"` / `"false"`). A string claim of a JWT is parsed the same way. A single value is a list of one.
- **The wrong type** reads as missing, with a warning naming the claim, never its value. In a list, only the elements of the wrong type are dropped.
- **Required?** Put `has_claims::<String>("territories")` in the route's `require`: a caller without it gets a `403`.

## Where the identity comes from

### Headers from a gateway: the default

Nothing to configure when your gateway sends `username`, `roles` and `tenant`.
The roles header is a JSON array when it starts with `[`, a comma-separated list
otherwise. Other names:

```rust
use granted::{Granted, HeaderProvider};

let provider = HeaderProvider::new()
    .username_header("X-User")
    .roles_header("X-Roles")
    .tenant_header("X-Tenant");
let granted = Granted::builder().provider(provider).build();
```

Nothing is verified: the service must only be reachable through the gateway,
which must strip these headers from inbound requests.

### A JWT

```rust
use granted::{ClaimMapping, ConfigError, Granted, JwtProvider};

fn granted() -> Result<Granted, ConfigError> {
    let provider = JwtProvider::builder()
        .claims(ClaimMapping::KEYCLOAK)
        .jwks_uri("https://sso.example.com/realms/acme/protocol/openid-connect/certs")
        .build()?;
    Ok(Granted::builder().provider(provider).build())
}
```

Reads `Authorization: Bearer <token>`. A token that is missing, malformed or
fails verification gives an **anonymous** caller, never an error; your specs
refuse it. The token is never logged. The identity headers are never read.

| Key material | |
|---|---|
| `key` / `key_file` | a PEM public key (`ES256` by default, `algorithms` to change it) or, with `HS*` algorithms, a shared secret |
| `jwks_uri` | the identity provider's JWK Set: fetched on first use, cached, re-fetched when a token is signed by a key rotated in since |
| `provider` | an OpenID Provider, by its discovery document, or by its issuer and JWK Set given outright; call it once per provider |

**With a JWK Set, no algorithm to configure.** Each key verifies with the
algorithm the set declares for it: RS256/384/512, PS256/384/512, ES256/384/512
or EdDSA. A key published without `alg` gets the one its type implies. The
algorithm never comes from the token, which rules out `alg: none` and RSA/HMAC
confusion. `algorithms`, when set, is an allowlist; `HS*` is refused by `build`.

| Option | Default | |
|---|---|---|
| `claims` | `sub`, `roles`, `tenant` | presets `RFC9068`, `AZURE_AD`, `KEYCLOAK`, `OKTA`; dotted paths allowed |
| `issuer` | not checked | accepted `iss`; call it again for another |
| `audience` | not checked | accepted `aud`: values and patterns |
| `jwks_cache_max_age` | 10 min | keys older than this are re-fetched, so a withdrawn key stops being accepted |
| `jwks_cooldown` | 30 s | never two fetches closer than this, so forged `kid`s can't hammer the identity provider |
| `jwks_timeout` | 5 s | of a fetch |
| `http_client` | | a private certificate authority, a proxy |

A failed fetch keeps the last known keys and logs a warning. Concurrent requests
share one fetch.

#### Several identity providers, and the services of your cluster

```rust
use granted::{ConfigError, JwtProvider, OpenIdProvider};

fn provider() -> Result<JwtProvider, ConfigError> {
    let cluster = OpenIdProvider::issuer(
        "https://kubernetes.default.svc.cluster.local",
        "https://kubernetes.default.svc/openid/v1/jwks",
    )
    .bearer_token_file("/var/run/secrets/kubernetes.io/serviceaccount/token")
    .bypass("system:serviceaccount:my-namespace:*")
    .skip_readiness();
    JwtProvider::builder()
        // /.well-known/openid-configuration is appended
        .provider(OpenIdProvider::discovery("https://sso.example.com/realms/acme"))
        .provider(cluster)
        .build()
}
```

A token is verified only with the keys of the provider whose issuer is its
`iss`; no URL is ever taken from the token. A provider's `bypass` gives the `sub`
patterns whose tokens - from that provider only - pass every `require`: the
services of your namespace call each other with their pod's token.

The Kubernetes API server's certificate is signed by the cluster's own authority
(`/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`): trust it with
`http_client`.

#### Readiness

Without its providers' keys, the provider refuses every token: the service isn't
ready to serve. `ready` says so. Keep a clone of the provider for your readiness
endpoint:

```rust
use std::time::Duration;

use axum::{extract::State, http::StatusCode};
use granted::JwtProvider;

async fn ready(State(provider): State<JwtProvider>) -> Result<StatusCode, (StatusCode, String)> {
    match tokio::time::timeout(Duration::from_secs(3), provider.ready()).await {
        Ok(Ok(())) => Ok(StatusCode::NO_CONTENT),
        // Names each provider without keys, and why.
        Ok(Err(why)) => Err((StatusCode::SERVICE_UNAVAILABLE, why.to_string())),
        Err(_) => Err((StatusCode::SERVICE_UNAVAILABLE, "still fetching the keys".into())),
    }
}
```

- It asks what a verification asks, through the same cache and cooldown: probing it in a loop never fetches more than once per `jwks_cooldown`.
- A provider with `skip_readiness()` is left out: the Kubernetes API server, whose keys only verify service accounts. Its outage mustn't take the service out of its users' traffic.
- With a `key`, or `unverified`, there is nothing to wait for.

### Your own provider

```rust
use granted::{Granted, Principal, provider_fn};

let provider = provider_fn(|request| Principal {
    username: if request.uri.path() == "/demo" { "demo".into() } else { String::new() },
    roles: vec!["USER".into()],
    ..Principal::default()
});
let granted = Granted::builder().provider(provider).build();
```

Implement the `Provider` trait for one that awaits: a session store, a database.

## Roles

```rust
use granted::Granted;

let granted = Granted::builder()
    .role_hierarchy([("ADMIN", ["MANAGER"]), ("MANAGER", ["USER"])]) // transitive
    .known_roles(["ADMIN", "MANAGER", "USER"]) // drop the roles meant for other services
    .build();
```

The hierarchy is expanded first, then the unknown roles are dropped. `roles()`
gives the roles the specs saw. `.disabled(true)` lets every request through while
still reading the caller, for a local profile.

## OpenAPI

granted depends on no OpenAPI library: `describe` gives what to write on the
operation, from the specs given to `require`.

```rust
use granted::{and, describe, has_role, or};

let rule = [or([has_role("ADMIN"), and([has_role("MANAGER"), has_role("AUDIT")])])];
let d = describe("bearer", &rule); // the security scheme your document declares

assert_eq!(
    serde_json::to_value(&d.security).unwrap(),
    serde_json::json!([{ "bearer": ["ADMIN"] }, { "bearer": ["MANAGER", "AUDIT"] }]),
);
assert_eq!(
    d.forbidden.as_deref(),
    Some("Forbidden unless: hasRole(ADMIN) or (hasRole(MANAGER) and hasRole(AUDIT))"),
);
```

- `security` entries are alternatives (or); the roles of one entry are all required (and).
- A branch with no role - `is_user`, `is_authenticated`, `not(...)`, a spec of your own - gives `{"bearer": []}`, an authenticated caller; `is_true()` gives `{}`. `is_false()` gives `None`: an empty `security` would mean "open".
- `forbidden` is the `403` response's description; `None` when an anonymous caller gets through anyway.

The same document as the other implementations'.

## License

[Apache-2.0](https://github.com/softwarity/granted/blob/main/LICENSE)
