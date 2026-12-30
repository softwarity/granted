<p align="center">
  <a href="https://www.softwarity.io/">
    <img src="https://www.softwarity.io/img/softwarity.svg" alt="Softwarity" height="60">
  </a>
</p>

# granted

<p align="center">
  <a href="https://github.com/softwarity/granted/blob/main/LICENSE">
    <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="license">
  </a>
  <a href="https://github.com/softwarity/granted/actions/workflows/unit-tests.yml">
    <img src="https://github.com/softwarity/granted/actions/workflows/unit-tests.yml/badge.svg" alt="Unit tests">
  </a>
</p>

**Decide, route by route, who may call your service.**

granted doesn't log anyone in. A gateway or an identity provider has authenticated the caller and passes the identity on, as HTTP headers or as a signed JWT. granted reads it, checks what each route requires, and hands your code the caller: username, roles, tenant, and any other claim.

It exists for NestJS, Quarkus, Go and Rust, and the four decide the same way.

📚 **Documentation:** [softwarity.github.io/granted](https://softwarity.github.io/granted/)

## The same route in each language

Sales staff list the orders of their own territories: the role opens the route, the claim scopes the data.

**NestJS**

```ts
@Get('orders')
@GrantedTo(hasRole('SALES'))
list(@GrantedClaim('territories', { type: 'string', array: true }) territories: string[]) {
  return this.orders.find({ where: { territory: In(territories) } });
}
```

**Quarkus**

```java
@GET
@Path("orders")
@RolesAllowed("SALES")
public List<Order> list(@GrantedClaim("territories") List<String> territories) {
    return Order.list("territory in ?1", territories);
}
```

**Go**

```go
mux.Handle("GET /orders", g.Require(granted.HasRole("SALES"))(http.HandlerFunc(list)))

func list(w http.ResponseWriter, r *http.Request) {
	territories := granted.Claims[string](r.Context(), "territories")
	orders, err := store.OrdersIn(r.Context(), territories)
	…
}
```

**Rust**

```rust
Router::new().route("/orders", get(list).layer(granted.require(has_role("SALES"))))

async fn list(caller: Caller, State(store): State<Store>) -> Json<Vec<Order>> {
    let territories: Vec<String> = caller.claims("territories");
    Json(store.orders_in(&territories).await)
}
```

## Install

| | Package | |
|---|---|---|
| [NestJS](./packages/nestjs) | `@softwarity/nestjs-granted` | `npm install @softwarity/nestjs-granted` |
| [Quarkus](./quarkus) | `io.softwarity:quarkus-granted` | on Maven Central |
| [Go](./go) (`net/http`) | `github.com/softwarity/granted/go/v5` | `go get github.com/softwarity/granted/go/v5` |
| [Rust](./rust) (axum) | `granted` | `cargo add granted` |
| [CSS](./packages/css) (Sass) | `@softwarity/css-granted` | `npm install @softwarity/css-granted` |

Every package carries one version: two services on the same number, whatever their language, read the caller and decide the same way.

## What a route can require

| Rule | Passes when |
|---|---|
| `hasRole('ADMIN')` | the caller holds the role, or one that implies it |
| `isAuthenticated()` | something identified the caller |
| `isUser('Param', 'id')` | the request names the caller, in its path, query or body: `PATCH /users/{id}` |
| `isTenant('Param', 'tenant')` | the request names the caller's tenant |
| `and(...)`, `or(...)`, `not(...)` | they combine: `or(hasRole('ADMIN'), isUser('Param', 'id'))` |

These are the NestJS names; Go and Rust have the same rules under their own conventions (`HasRole`, `has_role`), and also check that a claim is there (`HasClaims`, `has_claims`). Quarkus keeps the annotations it already has, `@RolesAllowed` and `@Authenticated`: granted tells it who the caller is and which roles count.

**A refusal** tells the caller nothing about the rules. The reason is in the log:

```
GET /reports denied: hasRole(ADMIN) not met by 'bob' (roles: USER; tenant: acme)
```

**Roles** can imply others (`ADMIN` implies `USER`), and the ones meant for other services can be left out.

**Claims** are read with their type, from the same place as the rest of the identity. A value of the wrong type reads as missing.

## Where the identity comes from

- **A gateway's headers**, by default: `username`, `roles`, `tenant`, or the names you choose. The service must only be reachable through the gateway, which must strip these headers from inbound requests.
- **A JWT**, verified with a PEM key or with the keys your identity provider publishes (JWK Set). Presets read the claims of Keycloak, Microsoft Entra ID, Okta and RFC 9068 tokens. A rotated key is picked up without a restart, and the algorithm never comes from the token.
- **Several identity providers** at once, each found by its discovery document. A token is only verified with the keys of its own issuer.
- **The services of your Kubernetes cluster**, by their pod's token: the service accounts you name pass every rule.
- **Your own code**: a session store, another protocol.

A missing or invalid token gives an anonymous caller, never an error: the route's rule refuses it.

## Around it

- **OpenAPI.** Each route's rule goes in the service's document: the roles in `security`, the rule in clear in the `403`. The same document in every language.
- **Readiness** (Quarkus, Go, Rust). A service that couldn't fetch its identity provider's keys refuses every token. A readiness check says so, and why.

## On the page

[`@softwarity/css-granted`](./packages/css) hides what the user's roles don't allow, with the same vocabulary, in pure CSS:

```html
<button any-role="ADMIN EDITOR">Edit</button>
<button granted-to="can-publish">Publish</button>
```

It protects nothing: it spares the user a button that would answer `403`. The service is what refuses.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md). Changes go under `## NEXT RELEASE` in [RELEASE_NOTES.md](./RELEASE_NOTES.md).

## License

[Apache-2.0](./LICENSE)
