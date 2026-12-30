import { Component, ChangeDetectionStrategy } from "@angular/core";
import { MatTabsModule } from "@angular/material/tabs";
import { RouterLink } from "@angular/router";
import { BrandComponent } from "../brand/brand.component";
import { CodeComponent } from "../code/code.component";

@Component({
  selector: "app-overview",
  imports: [CodeComponent, RouterLink, MatTabsModule, BrandComponent],
  styles: [
    `
      .tab-label {
        display: inline-flex;
        align-items: center;
        gap: 8px;
      }
    `,
  ],
  changeDetection: ChangeDetectionStrategy.Eager,
  template: `
    <h2>Overview</h2>
    <p>
      <strong>granted</strong> decides, route by route, who may call your
      service. It doesn't log anyone in: something in front of your service — a
      gateway, an identity provider — has authenticated the caller and passes
      the identity on. granted reads it, checks what each route requires, and
      hands your code the caller.
    </p>
    <p>
      The same route — sales staff, each on the territories of their tenant — in
      each implementation:
    </p>
    <mat-tab-group animationDuration="0ms" mat-stretch-tabs="false">
      <mat-tab>
        <ng-template mat-tab-label
          ><span class="tab-label"
            ><app-brand brand="nestjs" /> NestJS</span
          ></ng-template
        >
        <app-code lang="ts"
          >&#64;Get('orders') &#64;GrantedTo(hasRole('SALES'))
          list(&#64;GrantedClaim('territories', &#123; type: 'string', array:
          true &#125;) territories: string[]) &#123; return
          this.orders.find(&#123; where: &#123; territory: In(territories)
          &#125; &#125;); &#125;</app-code
        >
      </mat-tab>
      <mat-tab>
        <ng-template mat-tab-label
          ><span class="tab-label"
            ><app-brand brand="quarkus" /> Quarkus</span
          ></ng-template
        >
        <app-code lang="java"
          >&#64;GET &#64;Path("orders") &#64;RolesAllowed("SALES") public
          List&lt;Order&gt; list(&#64;GrantedClaim("territories")
          List&lt;String&gt; territories) &#123; return Order.list("territory in
          ?1", territories); &#125;</app-code
        >
      </mat-tab>
      <mat-tab>
        <ng-template mat-tab-label
          ><span class="tab-label"
            ><app-brand brand="go" /> Go</span
          ></ng-template
        >
        <app-code lang="go"
          >mux.Handle("GET /orders",
          g.Require(granted.HasRole("SALES"))(http.HandlerFunc(list))) func
          list(w http.ResponseWriter, r *http.Request) &#123; territories :=
          granted.Claims[string](r.Context(), "territories") orders, err :=
          store.OrdersIn(r.Context(), territories) … &#125;</app-code
        >
      </mat-tab>
      <mat-tab>
        <ng-template mat-tab-label
          ><span class="tab-label"
            ><app-brand brand="rust" /> Rust</span
          ></ng-template
        >
        <app-code lang="rust"
          >Router::new().route("/orders",
          get(list).layer(granted.require(has_role("SALES")))) async fn
          list(caller: Caller, State(store): State&lt;Store&gt;) -&gt;
          Json&lt;Vec&lt;Order&gt;&gt; &#123; let territories: Vec&lt;String&gt;
          = caller.claims("territories");
          Json(store.orders_in(&amp;territories).await) &#125;</app-code
        >
      </mat-tab>
    </mat-tab-group>

    <h3>The model</h3>
    <table>
      <thead>
        <tr>
          <th></th>
          <th>What it covers</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>The caller</strong></td>
          <td>
            Read from the headers a gateway forwards (<code>username</code>,
            <code>roles</code>, <code>tenant</code>), or from a JWT verified
            with a key or the identity provider's JWKS. A missing or invalid
            token gives an anonymous caller, never an error.
          </td>
        </tr>
        <tr>
          <td><strong>Rules</strong></td>
          <td>
            Each route says what it requires — a role, being logged in, owning
            the record it names — and the rules combine with <code>and</code>,
            <code>or</code>, <code>not</code>. A request that fails one is
            refused with a <code>403</code>, and the reason is logged.
          </td>
        </tr>
        <tr>
          <td><strong>Roles</strong></td>
          <td>
            One role can imply others (<code>ADMIN</code> implies
            <code>USER</code>), and the roles meant for other services can be
            left out.
          </td>
        </tr>
        <tr>
          <td><strong>Claims</strong></td>
          <td>
            Roles decide <em>which actions</em> a caller may take; claims scope
            <em>which data</em> — the territories a tenant may touch, an amount
            it may not exceed.
          </td>
        </tr>
      </tbody>
    </table>

    <h3>Implementations</h3>
    <table>
      <thead>
        <tr>
          <th>Framework</th>
          <th>Package</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><a routerLink="/nestjs">NestJS</a></td>
          <td><code>&#64;softwarity/nestjs-granted</code> (npm)</td>
          <td>Available</td>
        </tr>
        <tr>
          <td><a routerLink="/quarkus">Quarkus</a></td>
          <td><code>io.softwarity:quarkus-granted</code> (Maven Central)</td>
          <td>Available</td>
        </tr>
        <tr>
          <td><a routerLink="/go">Go</a></td>
          <td><code>github.com/softwarity/granted/go/v5</code></td>
          <td>Available</td>
        </tr>
        <tr>
          <td><a routerLink="/rust">Rust</a></td>
          <td><code>granted</code> (crates.io), for axum</td>
          <td>Available</td>
        </tr>
      </tbody>
    </table>
    <div class="callout">
      Every implementation carries the same version: they implement the same
      behaviour, so two services on the same number — whatever their language —
      read the caller and decide the same way.
    </div>

    <h3>On the page</h3>
    <p>
      <a routerLink="/css"><code>&#64;softwarity/css-granted</code></a> hides
      what the user's roles don't allow, with the same vocabulary, in pure CSS:
      <code>&lt;button any-role="ADMIN EDITOR"&gt;</code>. It protects nothing:
      it spares the user a button that would answer <code>403</code>.
    </p>
  `,
})
export class OverviewComponent {}
