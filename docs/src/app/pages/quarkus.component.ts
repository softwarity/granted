import { Component, ChangeDetectionStrategy } from "@angular/core";
import { CodeComponent } from "../code/code.component";

@Component({
  selector: "app-quarkus",
  imports: [CodeComponent],
  changeDetection: ChangeDetectionStrategy.Eager,
  template: `
    <h2>Quarkus</h2>
    <p>
      <strong>io.softwarity:quarkus-granted</strong> is a Quarkus extension with
      the behaviour of nestjs-granted: the caller from the gateway's headers or
      from a JWT — verified by granted itself, or by quarkus-oidc /
      quarkus-smallrye-jwt — its roles shaped by a hierarchy, injected into your
      resource methods, every refusal explained in the log. The rules are the
      ones Quarkus already has — <code>&#64;RolesAllowed</code>,
      <code>&#64;Authenticated</code>, <code>&#64;PermitAll</code>,
      <code>&#64;DenyAll</code>.
    </p>

    <h3>Install</h3>
    <app-code lang="xml"
      >&lt;dependency&gt; &lt;groupId&gt;io.softwarity&lt;/groupId&gt;
      &lt;artifactId&gt;quarkus-granted&lt;/artifactId&gt;
      &lt;version&gt;5.8.0&lt;/version&gt; &lt;/dependency&gt;</app-code
    >
    <p>
      Quarkus 3.40, Java 21. Quarkus picks up
      <code>quarkus-granted-deployment</code> by itself.
    </p>

    <h3>Read the caller</h3>
    <app-code lang="java"
      >&#64;GET &#64;RolesAllowed("SALES") public List&lt;Order&gt;
      list(&#64;GrantedClaim("territories") List&lt;String&gt; territories)
      &#123; return Order.list("territory in ?1", territories); &#125; &#64;GET
      &#64;Path("/me") public Me me(&#64;GrantedUsername String username,
      &#64;GrantedRoles Set&lt;String&gt; roles, &#64;GrantedTenant String
      tenant) &#123; return new Me(username, roles, tenant); &#125;</app-code
    >
    <table>
      <thead>
        <tr>
          <th>Parameter</th>
          <th>Type</th>
          <th>When the caller has none</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><code>&#64;GrantedUsername</code></td>
          <td><code>String</code></td>
          <td><code>"anonymous"</code></td>
        </tr>
        <tr>
          <td><code>&#64;GrantedRoles</code></td>
          <td>
            <code>Set&lt;String&gt;</code> or <code>List&lt;String&gt;</code> —
            after the hierarchy and <code>known-roles</code>
          </td>
          <td>empty</td>
        </tr>
        <tr>
          <td><code>&#64;GrantedTenant</code></td>
          <td><code>String</code></td>
          <td><code>null</code></td>
        </tr>
        <tr>
          <td><code>&#64;GrantedClaim("name")</code></td>
          <td>
            <code>String</code>, <code>Integer</code>, <code>Long</code>,
            <code>Double</code>, <code>Boolean</code>, <code>Object</code>, or a
            <code>List</code> / <code>Set</code> of one of them
          </td>
          <td><code>null</code>, or an empty list</td>
        </tr>
        <tr>
          <td>
            <code>&#64;GrantedClaim(value = "name", required = true)</code>
          </td>
          <td>
            the same — a primitive (<code>int</code>, <code>long</code>…) needs
            <code>required</code>
          </td>
          <td>a <code>403</code></td>
        </tr>
      </tbody>
    </table>
    <p>
      Read for each request, never captured. A parameter of a type the
      annotation can't fill fails the build. Claims follow the rules of
      nestjs-granted's <code>&#64;GrantedClaim</code>: a list is a JSON array or
      a comma-separated list, a number or a boolean given as a string converts,
      a value of the wrong type is treated as missing — in a list, only the
      elements of the wrong type are dropped — with a warning that never shows
      the value. Outside a resource, inject the request-scoped
      <code>GrantedCaller</code>:
    </p>
    <app-code lang="java"
      >&#64;Inject GrantedCaller caller; List&lt;String&gt; territories =
      caller.claims("territories", String.class); String username =
      caller.username(); Optional&lt;Long&gt; max = caller.claim("maxAmount",
      Long.class); List&lt;String&gt; required =
      caller.requireClaims("territories", String.class); // or a 403</app-code
    >

    <h3>Where the caller comes from</h3>
    <p>
      <strong>Headers from a gateway</strong> — the default. Nothing to
      configure when the gateway sends <code>username</code>,
      <code>roles</code> (a JSON array or a comma-separated list) and
      <code>tenant</code>. Nothing is verified: the service must never be
      reachable except through the gateway.
    </p>
    <app-code lang="properties"
      >granted.headers.username=x-user granted.headers.roles=x-roles
      granted.headers.tenant=x-tenant</app-code
    >
    <p>
      <strong>A JWT verified by granted</strong> —
      <code>granted.source=jwt</code> and key material, every option of
      nestjs-granted's JWT provider. A missing or invalid token is an anonymous
      caller; the algorithm always comes from the key, never from the token.
    </p>
    <app-code lang="properties"
      >granted.source=jwt granted.jwt.preset=keycloak
      granted.jwt.public-key-file=config/jwt_public_key.pem # ES256 by default #
      or:
      granted.jwt.jwks-uri=https://sso.example.com/realms/acme/protocol/openid-connect/certs
      # or several OpenID Providers, routed by the token's iss:
      granted.jwt.discovery-uris[0].uri=https://gateway.example.com
      granted.jwt.discovery-uris[1].issuer=https://kubernetes.default.svc.cluster.local
      granted.jwt.discovery-uris[1].jwks-uri=https://kubernetes.default.svc/openid/v1/jwks
      granted.jwt.discovery-uris[1].bearer-token-file=/var/run/secrets/kubernetes.io/serviceaccount/token
      granted.jwt.discovery-uris[1].bypass=system:serviceaccount:my-namespace:*</app-code
    >
    <p>
      <strong>A JWT verified by quarkus-oidc or quarkus-smallrye-jwt</strong> —
      <code>granted.source=jwt</code>
      without key material: granted reads the token the extension verified, with
      the same claim mapping. With
      <code>granted.source=jwt</code>, no key material and neither extension,
      the application refuses to start: every caller would be anonymous.
    </p>

    <h3>A service of the cluster</h3>
    <p>
      The gateway's internal plane and the Kubernetes API server present
      certificates of the cluster's own authorities, which the JVM doesn't know.
      Name a configuration of Quarkus's TLS registry: every discovery document
      and JWK Set is fetched with it — a provider can name its own. The host
      name is always verified; a configuration trusting every certificate stops
      the start, unless <code>quarkus.tls.trust-all</code> is on.
    </p>
    <app-code lang="properties"
      >granted.source=jwt granted.jwt.tls-configuration-name=cluster
      quarkus.tls.cluster.trust-store.pem.certs=&#36;&#123;TLS_CA_FILES&#125;
      granted.jwt.audience=my-service # The gateway, on its internal plane:
      granted.jwt.discovery-uris[0].uri=https://meerkat-internal.my-namespace.svc
      # The Kubernetes API server: its keys, fetched with the pod's token,
      verify the service accounts.
      granted.jwt.discovery-uris[1].issuer=https://kubernetes.default.svc.cluster.local
      granted.jwt.discovery-uris[1].jwks-uri=https://kubernetes.default.svc/openid/v1/jwks
      granted.jwt.discovery-uris[1].bearer-token-file=/var/run/secrets/kubernetes.io/serviceaccount/token
      granted.jwt.discovery-uris[1].bypass=system:serviceaccount:my-namespace:*
      granted.jwt.discovery-uris[1].readiness=false
      granted.role-hierarchy.ROLE_ADMIN=ROLE_USER</app-code
    >
    <p>
      <code>TLS_CA_FILES</code> lists the PEM files of the authorities, e.g.
      <code
        >/etc/tls/ca.crt,/var/run/secrets/kubernetes.io/serviceaccount/ca.crt</code
      >. The service accounts of <code>my-namespace</code> pass every role check
      — those of that provider only.
    </p>

    <h3>Readiness</h3>
    <p>
      With <code>quarkus-smallrye-health</code>, granted registers the
      <code>granted-jwks</code> readiness check: without its providers' keys it
      refuses every token, so the service isn't ready. It is DOWN while a
      provider has no key, naming the provider and why — an HTTP status, a TLS
      handshake, a timeout — and UP with each one's number of keys. It asks what
      a verification asks, through the same cache, TLS configuration, bearer
      token and cooldown: probing it never hammers an IdP. A provider with
      <code>readiness=false</code> is left out — the Kubernetes API server,
      whose outage must not take the pod out of its users' traffic. With a PEM
      key there is nothing to fetch: UP.
      <code>granted.health.enabled=false</code> leaves the check out.
    </p>

    <h3 id="openapi">OpenAPI</h3>
    <p>
      With <code>quarkus-smallrye-openapi</code>, granted writes each route's
      rule into the generated document (<code>/q/openapi</code>), as
      nestjs-granted does for <code>&#64;GrantedTo</code>. Nothing to enable:
      without that extension, nothing happens.
    </p>
    <table>
      <thead>
        <tr>
          <th>Rule (the method's replaces the class's)</th>
          <th><code>security</code></th>
          <th>Responses</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><code>&#64;RolesAllowed(&#123;"A", "B"&#125;)</code></td>
          <td>
            <code>[&#123;bearer: [A]&#125;, &#123;bearer: [B]&#125;]</code>
          </td>
          <td>
            <code>401</code>,
            <code>403 Forbidden unless: hasRole(A) or hasRole(B)</code>
          </td>
        </tr>
        <tr>
          <td>
            <code>&#64;RolesAllowed("**")</code>,
            <code>&#64;Authenticated</code>
          </td>
          <td><code>[&#123;bearer: []&#125;]</code></td>
          <td>
            <code>401</code> — an authenticated caller always gets through: no
            <code>403</code>
          </td>
        </tr>
        <tr>
          <td><code>&#64;PermitAll</code></td>
          <td><code>[&#123;&#125;]</code></td>
          <td>—</td>
        </tr>
        <tr>
          <td><code>&#64;DenyAll</code></td>
          <td>none</td>
          <td>
            <code>401</code>,
            <code>403 Forbidden: nobody may call this route</code>
          </td>
        </tr>
      </tbody>
    </table>
    <ul>
      <li>
        A <code>401</code> where an anonymous caller is refused: Quarkus answers
        <code>401</code>, not <code>403</code>, to a caller without identity.
      </li>
      <li>
        <strong>What you declared stays</strong>: a
        <code>&#64;SecurityRequirement</code> is kept, granted's entries after
        it; a <code>401</code> or <code>403</code> of an
        <code>&#64;APIResponse</code> is kept unchanged. What smallrye-openapi
        adds on its own from the same annotations — every role in one entry,
        <code>401 Not Authorized</code>, <code>403 Not Allowed</code> — is
        replaced.
      </li>
      <li>
        The scheme is <code>bearer</code>, or
        <code>granted.openapi.security-scheme</code> (build time); it is added
        to the document as an HTTP bearer scheme unless the document defines one
        by that name.
      </li>
      <li>
        <code>$&#123;...&#125;</code> in <code>&#64;RolesAllowed</code> is
        resolved with the configuration the application is built with — the
        document is generated then; a value only given at startup is shown as
        written.
      </li>
      <li>
        A route without a rule is left alone, unless
        <code>quarkus.security.jaxrs.deny-unannotated-endpoints</code> or
        <code>default-roles-allowed</code> gives it one. Left alone too:
        <code>&#64;PermissionsAllowed</code>, sub-resource locators.
      </li>
    </ul>

    <h3>Roles</h3>
    <app-code lang="properties"
      >granted.role-hierarchy.ADMIN=MANAGER granted.role-hierarchy.MANAGER=USER
      granted.known-roles=ADMIN,MANAGER,USER</app-code
    >

    <h3>Why did a request get a 403?</h3>
    <p>
      Every refusal is logged at <code>WARN</code>, the rule spelled as
      nestjs-granted names it:
    </p>
    <app-code lang="text"
      >GET /orders denied: hasRole(SALES) not met by 'bob' (roles: USER; tenant:
      acme)</app-code
    >
    <p>
      The caller gets the bare
      <code
        >&#123;"statusCode":403,"error":"Forbidden","message":"Forbidden
        resource"&#125;</code
      >, unless <code>granted.access-denied.details=true</code>. An anonymous
      caller on a protected route gets a <code>401</code>.
    </p>

    <h3>Options</h3>
    <table>
      <thead>
        <tr>
          <th>Property</th>
          <th>Default</th>
          <th>Notes</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><code>granted.source</code></td>
          <td><code>headers</code></td>
          <td><code>headers</code> or <code>jwt</code></td>
        </tr>
        <tr>
          <td>
            <code>granted.headers.username</code> / <code>.roles</code> /
            <code>.tenant</code>
          </td>
          <td>
            <code>username</code> / <code>roles</code> / <code>tenant</code>
          </td>
          <td>Header names</td>
        </tr>
        <tr>
          <td><code>granted.jwt.preset</code></td>
          <td>—</td>
          <td>
            <code>rfc9068</code>, <code>azure-ad</code>, <code>keycloak</code>,
            <code>okta</code>
          </td>
        </tr>
        <tr>
          <td>
            <code>granted.jwt.username-claim</code> /
            <code>.roles-claim</code> / <code>.tenant-claim</code>
          </td>
          <td>
            <code>sub</code> / <code>roles</code> / <code>tenant</code>, or the
            preset's
          </td>
          <td>Dotted paths allowed</td>
        </tr>
        <tr>
          <td>
            <code>granted.jwt.public-key</code> / <code>.public-key-file</code>
          </td>
          <td>—</td>
          <td>PEM public key or certificate; with HS*, the shared secret</td>
        </tr>
        <tr>
          <td><code>granted.jwt.algorithm</code></td>
          <td><code>ES256</code> with a PEM key</td>
          <td>
            A list; with a JWK Set, an allowlist (no <code>none</code>, no HS*)
          </td>
        </tr>
        <tr>
          <td><code>granted.jwt.jwks-uri</code></td>
          <td>—</td>
          <td>The issuer's JWK Set</td>
        </tr>
        <tr>
          <td><code>granted.jwt.discovery-uris[n].uri</code></td>
          <td>—</td>
          <td>Discovery document, or the URL it lives under</td>
        </tr>
        <tr>
          <td>
            <code>granted.jwt.discovery-uris[n].issuer</code> +
            <code>.jwks-uri</code>
          </td>
          <td>—</td>
          <td>Instead of <code>uri</code>: given outright</td>
        </tr>
        <tr>
          <td><code>granted.jwt.discovery-uris[n].bearer-token-file</code></td>
          <td>—</td>
          <td>Sent to this provider only, read at every fetch</td>
        </tr>
        <tr>
          <td><code>granted.jwt.discovery-uris[n].audience</code></td>
          <td><code>granted.jwt.audience</code></td>
          <td>This provider's accepted <code>aud</code></td>
        </tr>
        <tr>
          <td><code>granted.jwt.discovery-uris[n].bypass</code></td>
          <td>—</td>
          <td><code>sub</code> patterns passing every role check</td>
        </tr>
        <tr>
          <td>
            <code>granted.jwt.jwks-cache-max-age</code> /
            <code>.jwks-cooldown</code> / <code>.jwks-timeout</code>
          </td>
          <td><code>10M</code> / <code>30S</code> / <code>5S</code></td>
          <td>JWK Set and discovery document fetches</td>
        </tr>
        <tr>
          <td><code>granted.jwt.issuer</code> / <code>.audience</code></td>
          <td>—</td>
          <td>
            Accepted <code>iss</code> / <code>aud</code>;
            <code>/pattern/</code> for an audience regex
          </td>
        </tr>
        <tr>
          <td><code>granted.jwt.tls-configuration-name</code></td>
          <td>— (the JVM's authorities)</td>
          <td>
            The <code>quarkus.tls.&lt;name&gt;</code> configuration discovery
            documents and JWK Sets are fetched with
          </td>
        </tr>
        <tr>
          <td>
            <code>granted.jwt.discovery-uris[n].tls-configuration-name</code>
          </td>
          <td><code>granted.jwt.tls-configuration-name</code></td>
          <td>This provider's own</td>
        </tr>
        <tr>
          <td><code>granted.jwt.discovery-uris[n].readiness</code></td>
          <td><code>true</code></td>
          <td>
            Whether <code>granted-jwks</code> waits for this provider's keys
          </td>
        </tr>
        <tr>
          <td><code>granted.health.enabled</code></td>
          <td><code>true</code></td>
          <td>
            The <code>granted-jwks</code> readiness check, with
            <code>quarkus-smallrye-health</code> (build time)
          </td>
        </tr>
        <tr>
          <td><code>granted.openapi.security-scheme</code></td>
          <td><code>bearer</code></td>
          <td>
            The scheme the routes' requirements name in the OpenAPI document,
            with <code>quarkus-smallrye-openapi</code> (build time)
          </td>
        </tr>
        <tr>
          <td><code>granted.role-hierarchy.&lt;ROLE&gt;</code></td>
          <td>—</td>
          <td>The roles it implies</td>
        </tr>
        <tr>
          <td><code>granted.known-roles</code></td>
          <td>— (every role kept)</td>
          <td>The roles this service knows</td>
        </tr>
        <tr>
          <td><code>granted.access-denied.details</code></td>
          <td><code>false</code></td>
          <td>The reason of a 403 in the response too</td>
        </tr>
      </tbody>
    </table>
  `,
})
export class QuarkusComponent {}
