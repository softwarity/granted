import { Component, ChangeDetectionStrategy } from "@angular/core";
import { CodeComponent } from "../code/code.component";

@Component({
  selector: "app-rust",
  imports: [CodeComponent],
  changeDetection: ChangeDetectionStrategy.Eager,
  template: `
    <h2>Rust</h2>
    <p>
      The <strong>granted</strong> crate reads the caller of an axum service the
      way nestjs-granted does — from the gateway's headers or from a verified
      JWT — and checks each route with the same specs. Its middlewares are plain
      <code>tower</code> layers.
    </p>
    <app-code lang="bash">cargo add granted</app-code>
    <p>
      axum 0.8, Rust 1.88 or later. The JWT provider is the
      <code>jwt</code> feature, on by default:
      <code>default-features = false</code> leaves out its crypto and its HTTP
      client when a gateway sends headers.
    </p>

    <h3>Protect a route</h3>
    <app-code lang="rust"
      >let granted = Granted::default(); // the caller from the username, roles
      and tenant headers let app = Router::new() .route("/reports",
      get(reports).layer(granted.require(has_role("ADMIN"))))
      .route("/users/&#123;id&#125;",
      patch(update).layer(granted.require(or([has_role("ADMIN"), is_user(Param,
      "id")])))) .layer(granted.middleware());</app-code
    >
    <p>
      <code>has_role</code>, <code>is_authenticated</code>,
      <code>is_user</code>, <code>is_tenant</code>, <code>has_claim</code> /
      <code>has_claims</code>, combined with <code>and</code>, <code>or</code>,
      <code>not</code>; <code>Spec::new</code> for a rule of your own. A refused
      caller gets a bare <code>403</code>; the reason goes to
      <code>tracing</code>:
      <code>hasRole(ADMIN) not met by 'bob' (roles: USER; tenant: acme)</code>.
    </p>

    <h3>Read the caller</h3>
    <app-code lang="rust"
      >async fn list(caller: Caller) -&gt; String &#123; let user =
      caller.username(); // "anonymous" when nothing identified the caller let
      roles = caller.roles(); // after the hierarchy and the known roles let
      territories: Vec&lt;String&gt; = caller.claims("territories"); // any
      other claim, typed … &#125;</app-code
    >

    <h3>A JWT</h3>
    <app-code lang="rust"
      >let provider = JwtProvider::builder() .claims(ClaimMapping::KEYCLOAK)
      .jwks_uri("https://sso.example.com/realms/acme/protocol/openid-connect/certs")
      .build()?; let granted =
      Granted::builder().provider(provider).build();</app-code
    >
    <p>
      The same options as nestjs-granted, under Rust names: a PEM key or a JWK
      Set, several OpenID Providers (<code>provider</code>, by their discovery
      document, with a bearer token file and a <code>sub</code> bypass for the
      services of your cluster), issuer and audience, the cache, cooldown and
      timeout of the fetches. Each JWK Set key verifies with its own algorithm,
      never the one the token announces.
    </p>

    <h3 id="readiness">Readiness</h3>
    <p>
      Without its providers' keys, the provider refuses every token: the service
      isn't ready to serve.
      <code>ready</code> says so — wire it to your readiness endpoint:
    </p>
    <app-code lang="rust"
      >async fn ready(State(provider): State&lt;JwtProvider&gt;) -&gt;
      Result&lt;StatusCode, (StatusCode, String)&gt; &#123; match
      timeout(Duration::from_secs(3), provider.ready()).await &#123; Ok(Ok(()))
      =&gt; Ok(StatusCode::NO_CONTENT), Ok(Err(why)) =&gt;
      Err((StatusCode::SERVICE_UNAVAILABLE, why.to_string())), // each provider
      without keys, and why Err(_) =&gt; Err((StatusCode::SERVICE_UNAVAILABLE,
      "still fetching the keys".into())), &#125; &#125;</app-code
    >
    <ul>
      <li>
        It asks what a verification asks, through the same cache and cooldown:
        probing it in a loop never fetches more than once per
        <code>jwks_cooldown</code>.
      </li>
      <li>
        A provider with <code>skip_readiness()</code> is left out — the
        Kubernetes API server, whose keys only verify service accounts: its
        outage mustn't take the service out of its users' traffic.
      </li>
      <li>
        With a <code>key</code>, or <code>unverified</code>, there is nothing to
        wait for.
      </li>
    </ul>

    <h3>Roles</h3>
    <app-code lang="rust"
      >Granted::builder() .role_hierarchy([("ADMIN", ["MANAGER"]), ("MANAGER",
      ["USER"])]) // transitive .known_roles(["ADMIN", "MANAGER", "USER"]) //
      drop the roles meant for other services .build()</app-code
    >

    <h3 id="openapi">OpenAPI</h3>
    <p>
      granted depends on no OpenAPI library: <code>describe</code> gives what to
      write on an operation, from the specs given to <code>require</code> — the
      same document as nestjs-granted's.
    </p>
    <app-code lang="rust"
      >let rule = [or([has_role("ADMIN"), and([has_role("MANAGER"),
      has_role("AUDIT")])])]; let d = describe("bearer", &amp;rule); // the
      scheme your document declares // d.security → [&#123;"bearer":
      ["ADMIN"]&#125;, &#123;"bearer": ["MANAGER", "AUDIT"]&#125;] //
      d.forbidden → "Forbidden unless: hasRole(ADMIN) or (hasRole(MANAGER) and
      hasRole(AUDIT))"</app-code
    >
    <ul>
      <li>
        <code>security</code> entries are alternatives (or); the roles of one
        entry are all required (and).
      </li>
      <li>
        A branch with no role — <code>is_user</code>,
        <code>is_authenticated</code>, <code>not(…)</code>, a spec of your own —
        gives <code>&#123;"bearer": []&#125;</code>;
        <code>is_true()</code> gives <code>&#123;&#125;</code>;
        <code>is_false()</code> gives <code>None</code>.
      </li>
      <li>
        <code>forbidden</code> is the <code>403</code> response's description,
        <code>None</code> when an anonymous caller gets through anyway.
      </li>
    </ul>
    <p>
      The
      <a href="https://github.com/softwarity/granted/blob/main/rust/README.md"
        >crate's README</a
      >
      has every option.
    </p>
  `,
})
export class RustComponent {}
