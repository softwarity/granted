import { DOCUMENT } from "@angular/common";
import {
  Component,
  DestroyRef,
  inject,
  signal,
  ChangeDetectionStrategy,
} from "@angular/core";
import { RouterLink } from "@angular/router";
import { CodeComponent } from "../code/code.component";

@Component({
  selector: "app-css",
  imports: [CodeComponent, RouterLink],
  styles: [
    `
      .demo {
        border: 1px solid var(--border-color);
        border-radius: 8px;
        padding: 16px;
        margin-bottom: 16px;
      }
      .demo-roles {
        display: flex;
        flex-wrap: wrap;
        gap: 8px 20px;
        margin-bottom: 16px;
      }
      .demo-row {
        display: flex;
        align-items: center;
        flex-wrap: wrap;
        gap: 12px;
        min-height: 40px;
      }
      .demo-row button {
        padding: 4px 14px;
        border: 0;
        border-radius: 6px;
        background: var(--accent-green);
        color: #fff;
        font: inherit;
      }
    `,
  ],
  changeDetection: ChangeDetectionStrategy.Eager,
  template: `
    <h2>On the page: CSS</h2>
    <p>
      <strong>&#64;softwarity/css-granted</strong> shows or hides elements by
      the user's roles, in pure CSS. Write who sees an element on the element
      itself. No directive, no component: it works with Angular, React, Vue, or
      plain HTML.
    </p>
    <app-code lang="xml"
      >&lt;button any-role="ADMIN EDITOR"&gt;Edit&lt;/button&gt; &lt;button
      granted-to="can-publish"&gt;Publish&lt;/button&gt;</app-code
    >
    <div class="callout">
      <strong>This protects nothing.</strong> A hidden element is still in the
      page, and anyone can show it or call the URL behind it. The service must
      refuse: <a routerLink="/nestjs">NestJS</a>,
      <a routerLink="/quarkus">Quarkus</a>, <a routerLink="/go">Go</a>,
      <a routerLink="/rust">Rust</a>.
    </div>

    <h3>Try it</h3>
    <div class="demo">
      <div class="demo-roles" role="group" aria-label="Classes on body">
        @for (role of roles; track role) {
          <label
            ><input
              type="checkbox"
              [checked]="held().includes(role)"
              (change)="toggle(role)"
            />
            {{ role }}</label
          >
        }
      </div>
      <div class="demo-row">
        <button type="button" any-role="ADMIN EDITOR">Edit</button
        ><code>any-role="ADMIN EDITOR"</code>
      </div>
      <div class="demo-row">
        <button type="button" all-roles="EDITOR FR">Translate</button
        ><code>all-roles="EDITOR FR"</code>
      </div>
      <div class="demo-row">
        <button type="button" no-role="SUSPENDED">Comment</button
        ><code>no-role="SUSPENDED"</code>
      </div>
      <div class="demo-row">
        <button type="button" granted-to="can-publish">Publish</button
        ><code>granted-to="can-publish"</code>
      </div>
    </div>
    <p>
      Each box adds a class to this page's <code>&lt;body&gt;</code>.
      <code>can-publish</code> is a
      <a routerLink="/css" fragment="named-rules">named rule</a>: an
      <code>ADMIN</code>, or someone who is both <code>EDITOR</code> and
      <code>FR</code>.
    </p>

    <h3>Getting started</h3>
    <app-code lang="bash">npm install &#64;softwarity/css-granted</app-code>
    <p><strong>1. List your roles</strong>, in your global stylesheet:</p>
    <app-code lang="scss"
      >&#64;use '&#64;softwarity/css-granted' as granted; &#64;include
      granted.roles((ADMIN, EDITOR, FR, SUSPENDED));</app-code
    >
    <p>
      The package is Sass only. Angular finds it as it is. With the
      <code>sass</code> command, add <code>--load-path=node_modules</code>.
    </p>
    <p>
      <strong>2. Put the user's roles on <code>&lt;body&gt;</code></strong
      >, as classes, once you know who they are. Remove them on sign-out.
    </p>
    <app-code lang="ts">document.body.classList.add(...user.roles);</app-code>
    <p><strong>3. Say who sees what:</strong></p>
    <app-code lang="xml"
      >&lt;button any-role="ADMIN EDITOR"&gt;Edit&lt;/button&gt;</app-code
    >

    <h3 id="attributes">The attributes</h3>
    <table>
      <thead>
        <tr>
          <th>Attribute</th>
          <th>Shows when the user has</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><code>any-role="ADMIN EDITOR"</code></td>
          <td>at least one of the roles</td>
        </tr>
        <tr>
          <td><code>all-roles="EDITOR FR"</code></td>
          <td>all of the roles</td>
        </tr>
        <tr>
          <td><code>no-role="SUSPENDED"</code></td>
          <td>none of the roles</td>
        </tr>
        <tr>
          <td><code>granted-to="can-publish"</code></td>
          <td>what the named rule requires</td>
        </tr>
      </tbody>
    </table>
    <p>
      Several attributes on one element must <strong>all</strong> let it
      through:
    </p>
    <app-code lang="xml"
      >&lt;!-- (ADMIN or EDITOR) and FR and not SUSPENDED --&gt; &lt;button
      any-role="ADMIN EDITOR" all-roles="FR"
      no-role="SUSPENDED"&gt;Publish&lt;/button&gt;</app-code
    >
    <p>
      <code>anyRole</code>, <code>allRoles</code>, <code>noRole</code> and
      <code>grantedTo</code> work too: HTML ignores the case of attribute names.
    </p>

    <h3 id="named-rules">Named rules: <code>granted-to</code></h3>
    <p>
      When the attributes aren't enough, or when the same condition comes back
      on several screens, name it. A rule is written once, in Sass, and used by
      its name:
    </p>
    <app-code lang="scss"
      >&#64;include granted.roles( (ADMIN, EDITOR, FR, SUSPENDED), $rules: (
      can-publish: granted.any-of(ADMIN, granted.all-of(EDITOR, FR)),
      can-comment: granted.all-of(granted.is-authenticated(),
      granted.none-of(SUSPENDED)), ) );</app-code
    >
    <app-code lang="xml"
      >&lt;button granted-to="can-publish"&gt;Publish&lt;/button&gt; &lt;form
      granted-to="can-comment"&gt;…&lt;/form&gt;</app-code
    >
    <table>
      <thead>
        <tr>
          <th>In a rule</th>
          <th>Passes when</th>
          <th>In the service</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><code>ADMIN</code> or <code>granted.has-role(ADMIN)</code></td>
          <td>the user has the role</td>
          <td><code>hasRole('ADMIN')</code></td>
        </tr>
        <tr>
          <td><code>granted.any-of(a, b, …)</code></td>
          <td>one passes</td>
          <td><code>or(a, b, …)</code></td>
        </tr>
        <tr>
          <td><code>granted.all-of(a, b, …)</code></td>
          <td>all pass</td>
          <td><code>and(a, b, …)</code></td>
        </tr>
        <tr>
          <td><code>granted.none-of(a, b, …)</code></td>
          <td>none passes</td>
          <td><code>not(or(a, b, …))</code></td>
        </tr>
        <tr>
          <td><code>granted.is-authenticated()</code></td>
          <td>
            <code>&lt;body&gt;</code> has the class <code>authenticated</code>,
            which you add on sign-in
          </td>
          <td><code>isAuthenticated()</code></td>
        </tr>
      </tbody>
    </table>
    <p>
      Each argument is a role or another rule, so they nest as deep as you need.
      The names differ from the service's because <code>and</code>,
      <code>or</code> and <code>not</code> are reserved in Sass.
    </p>
    <p>
      <code>granted-to</code> takes <strong>one</strong> name. To require two
      rules, write a third one with <code>all-of</code>, or combine with the
      other attributes.
    </p>
    <p>
      The same rule in the service, which is what refuses. Nothing keeps the two
      in step: change them together.
    </p>
    <app-code lang="ts"
      >&#64;Post('articles/:id/publish') &#64;GrantedTo(or(hasRole('ADMIN'),
      and(hasRole('EDITOR'), hasRole('FR')))) publish() &#123;&#125;</app-code
    >

    <h3>Options</h3>
    <app-code lang="scss"
      >&#64;include granted.roles($known-roles, $superuser-role: null, $apply:
      true, $rules: ());</app-code
    >
    <table>
      <thead>
        <tr>
          <th>Parameter</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><code>$known-roles</code></td>
          <td>
            Every role used in an attribute or a rule. With a single role, keep
            the comma: <code>(ADMIN,)</code>.
          </td>
        </tr>
        <tr>
          <td><code>$superuser-role</code></td>
          <td>
            A role that sees everything, whatever the attributes say,
            <code>no-role</code> included.
          </td>
        </tr>
        <tr>
          <td><code>$apply</code></td>
          <td>
            <code>false</code> emits nothing, so everything shows: for a demo
            build.
          </td>
        </tr>
        <tr>
          <td><code>$rules</code></td>
          <td>The named rules, <code>name: rule</code>.</td>
        </tr>
      </tbody>
    </table>
    <p>
      A role with special characters, or that Sass reads as something else (a
      colour name, a number), goes in quotes:
      <code>('orders:write', '2fa', 'red')</code>. In HTML and on
      <code>&lt;body&gt;</code>, write it as it is.
    </p>

    <h3>Good to know</h3>
    <ul>
      <li>
        <strong>An element that shows is left alone.</strong> The rules only
        hide, so it keeps its own <code>display</code>, and one your application
        hides itself stays hidden.
      </li>
      <li>
        <strong>A typo doesn't always hide.</strong> An unknown name in
        <code>any-role</code> or <code>granted-to</code> never lets anyone
        through. In <code>all-roles</code> and <code>no-role</code> it is
        ignored, so the element may <strong>show</strong>: check that the role
        is in <code>$known-roles</code>. Inside a rule, an unknown role stops
        the compilation.
      </li>
      <li>
        <strong>Before the roles are on <code>&lt;body&gt;</code></strong
        >, <code>any-role</code> and <code>all-roles</code> hide, but
        <code>no-role</code> shows, and so does a rule made only of
        <code>none-of</code>. Add <code>is-authenticated()</code> to the rule to
        wait for the user.
      </li>
      <li>
        <strong>Role hierarchy.</strong> If <code>ADMIN</code> implies
        <code>EDITOR</code> in your service, put both on
        <code>&lt;body&gt;</code>: CSS only sees the classes that are there.
      </li>
      <li>
        <strong>Other attributes of the user</strong> (a country, a plan) work
        like roles: add a class, and list it.
      </li>
      <li>
        <strong>No <code>isUser</code> nor <code>isTenant</code>.</strong> CSS
        can't compare two values, such as a record's owner and the current user.
        Test that in your code.
      </li>
      <li>
        <strong>Shadow DOM.</strong> A page's stylesheet doesn't reach inside a
        web component's shadow root. Angular's default encapsulation is not
        concerned.
      </li>
    </ul>
    <p>Chrome and Edge 88, Firefox 84, Safari 14, and later.</p>
  `,
})
export class CssComponent {
  private readonly body = inject(DOCUMENT).body;

  protected readonly roles = ["ADMIN", "EDITOR", "FR", "SUSPENDED"];
  protected readonly held = signal<string[]>(["EDITOR"]);

  constructor() {
    this.body.classList.add(...this.held());
    inject(DestroyRef).onDestroy(() =>
      this.body.classList.remove(...this.roles),
    );
  }

  protected toggle(role: string): void {
    this.body.classList.toggle(role);
    this.held.set(
      this.roles.filter((name) => this.body.classList.contains(name)),
    );
  }
}
