# @softwarity/css-granted

[![npm version](https://img.shields.io/npm/v/@softwarity/css-granted.svg)](https://www.npmjs.com/package/@softwarity/css-granted)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-yellow.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Unit tests](https://github.com/softwarity/granted/actions/workflows/unit-tests.yml/badge.svg)](https://github.com/softwarity/granted/actions/workflows/unit-tests.yml)

**Show or hide elements by the user's roles, in pure CSS.** Write who sees an element on the element itself. No directive, no component: it works with Angular, React, Vue, or plain HTML.

```html
<button any-role="ADMIN EDITOR">Edit</button>
<button granted-to="can-publish">Publish</button>
```

> **This protects nothing.** A hidden element is still in the page, and anyone can show it or call the URL behind it. The service must refuse: that is what [granted](https://github.com/softwarity/granted) does, for NestJS, Quarkus, Go and Rust.

📚 **Documentation, with a live demo:** [softwarity.github.io/granted](https://softwarity.github.io/granted/#/css)

## Getting started

```bash
npm install @softwarity/css-granted
```

**1. List your roles**, in your global stylesheet:

```scss
@use '@softwarity/css-granted' as granted;

@include granted.roles((ADMIN, EDITOR, FR, SUSPENDED));
```

The package is Sass only. Angular finds it as it is. With the `sass` command, add `--load-path=node_modules`.

**2. Put the user's roles on `<body>`**, as classes, once you know who they are:

```ts
document.body.classList.add(...user.roles);
```

On sign-out, remove them: `document.body.classList.remove(...user.roles)`.

**3. Say who sees what:**

```html
<button any-role="ADMIN EDITOR">Edit</button>
```

## The attributes

| Attribute | Shows when the user has |
|---|---|
| `any-role="ADMIN EDITOR"` | at least one of the roles |
| `all-roles="EDITOR FR"` | all of the roles |
| `no-role="SUSPENDED"` | none of the roles |
| `granted-to="can-publish"` | what the [named rule](#named-rules-granted-to) requires |

Several attributes on one element must **all** let it through:

```html
<!-- (ADMIN or EDITOR) and FR and not SUSPENDED -->
<button any-role="ADMIN EDITOR" all-roles="FR" no-role="SUSPENDED">Publish</button>
```

`anyRole`, `allRoles`, `noRole` and `grantedTo` work too: HTML ignores the case of attribute names.

## Named rules: `granted-to`

When the attributes aren't enough, or when the same condition comes back on several screens, name it. A rule is written once, in Sass, and used by its name:

```scss
@include granted.roles(
  (ADMIN, EDITOR, FR, SUSPENDED),
  $rules: (
    can-publish: granted.any-of(ADMIN, granted.all-of(EDITOR, FR)),
    can-comment: granted.all-of(granted.is-authenticated(), granted.none-of(SUSPENDED)),
  )
);
```

```html
<button granted-to="can-publish">Publish</button>
<form granted-to="can-comment">…</form>
```

`can-publish` reads: an `ADMIN`, or someone who is both `EDITOR` and `FR`.

| In a rule | Passes when | In the service |
|---|---|---|
| `ADMIN` or `granted.has-role(ADMIN)` | the user has the role | `hasRole('ADMIN')` |
| `granted.any-of(a, b, …)` | one passes | `or(a, b, …)` |
| `granted.all-of(a, b, …)` | all pass | `and(a, b, …)` |
| `granted.none-of(a, b, …)` | none passes | `not(or(a, b, …))` |
| `granted.is-authenticated()` | `<body>` has the class `authenticated`, which you add on sign-in | `isAuthenticated()` |

Each argument is a role or another rule, so they nest as deep as you need. The names differ from the service's because `and`, `or` and `not` are reserved in Sass.

`granted-to` takes **one** name. To require two rules, write a third one with `all-of`, or combine with the other attributes.

**The same rule on both sides:**

```ts
// The service, which refuses
@Post('articles/:id/publish')
@GrantedTo(or(hasRole('ADMIN'), and(hasRole('EDITOR'), hasRole('FR'))))
publish() {}
```

```html
<!-- The page, which doesn't show a button that would answer 403 -->
<button granted-to="can-publish">Publish</button>
```

Nothing keeps the two in step: change them together.

## Options

```scss
@include granted.roles($known-roles, $superuser-role: null, $apply: true, $rules: ());
```

| Parameter | |
|---|---|
| `$known-roles` | Every role used in an attribute or a rule. With a single role, keep the comma: `(ADMIN,)`. |
| `$superuser-role` | A role that sees everything, whatever the attributes say, `no-role` included. |
| `$apply` | `false` emits nothing, so everything shows: for a demo build. |
| `$rules` | The named rules, `name: rule`. |

A role with special characters, or that Sass reads as something else (a colour name, a number), goes in quotes: `('orders:write', '2fa', 'red')`. In HTML and on `<body>`, write it as it is.

## Good to know

- **An element that shows is left alone.** The rules only hide, so it keeps its own `display`, and one your application hides itself stays hidden.
- **A typo doesn't always hide.** An unknown name in `any-role` or `granted-to` never lets anyone through. In `all-roles` and `no-role` it is ignored, so the element may **show**: check that the role is in `$known-roles`. Inside a rule, an unknown role stops the compilation.
- **Before the roles are on `<body>`**, `any-role` and `all-roles` hide, but `no-role` shows, and so does a rule made only of `none-of`. Add `is-authenticated()` to the rule to wait for the user.
- **Role hierarchy.** If `ADMIN` implies `EDITOR` in your service, put both on `<body>`: CSS only sees the classes that are there.
- **Other attributes of the user** (a country, a plan) work like roles: add a class, and list it.
- **No `isUser` nor `isTenant`.** CSS can't compare two values, such as a record's owner and the current user. Test that in your code.
- **Shadow DOM.** A page's stylesheet doesn't reach inside a web component's shadow root. Angular's default encapsulation is not concerned.

## Browsers

Chrome and Edge 88, Firefox 84, Safari 14, and later.

## License

[Apache-2.0](./LICENSE)
