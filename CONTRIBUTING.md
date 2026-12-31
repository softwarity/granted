# Contributing

Thanks for considering a contribution to **granted**.

## Repository layout

| Path | What | Published as |
|---|---|---|
| `packages/nestjs/` | The NestJS library | [`@softwarity/nestjs-granted`](https://www.npmjs.com/package/@softwarity/nestjs-granted) on npm |
| `packages/css/` | The Sass mixin that shows or hides elements by role | [`@softwarity/css-granted`](https://www.npmjs.com/package/@softwarity/css-granted) on npm |
| `quarkus/` | The Quarkus extension: `runtime/` and `deployment/` are published, `integration-tests/` and `integration-tests-jwt/` are the applications the tests run against | [`io.softwarity:quarkus-granted`](https://central.sonatype.com/artifact/io.softwarity/quarkus-granted) on Maven Central |
| `go/` | The Go module | [`github.com/softwarity/granted/go/v5`](https://pkg.go.dev/github.com/softwarity/granted/go/v5), a `go/vX.Y.Z` tag — Go has no registry |
| `rust/` | The Rust crate, for axum | [`granted`](https://crates.io/crates/granted) on crates.io |
| `docs/` | The documentation site (Angular) | [softwarity.github.io/granted](https://softwarity.github.io/granted/) |
| `scripts/` | Release helpers: `version-all.mjs`, `publish.sh` | — |

Every package carries the same version: they implement one behaviour, and a NestJS, a Quarkus, a Go and a Rust service on the same number must decide the same way. `css-granted` follows the number but decides nothing: it only shows or hides.

## Local setup

```bash
git clone https://github.com/softwarity/granted.git
cd granted
npm ci
npm test
npm run build
```

`css-granted` is tested in a real browser; install it once with `npx playwright install chromium`.

`npm ci`, `npm test`, `npm run lint` and `npm run build` at the root run in every package of the npm workspace.

The test suites need **Node.js ≥ 24.9**: NestJS 12 ships as ESM only, and Jest loads it through its `require(esm)` support (the `test` scripts pass `--experimental-vm-modules` for you).

The Quarkus library needs **Java 21**; the Maven wrapper brings Maven:

```bash
cd quarkus
./mvnw verify
```

The Go module needs **Go 1.25** (`jwx` v3 requires it):

```bash
cd go
go vet ./...
go test -race ./...
```

The Rust crate needs **Rust 1.88**; its README's examples are tests too:

```bash
cd rust
cargo clippy --all-targets -- -D warnings
cargo test
```

## Documentation site

The doc site is an Angular app under `docs/`, outside the npm workspace. To run it locally:

```bash
cd docs
npm ci
npm start
```

It is deployed to GitHub Pages by the `deploy-doc.yml` workflow, on a push to `main` that changes `docs/`, or by hand (**Actions → Deploy Doc to GitHub Pages → Run workflow**).

## Code style

- TypeScript strict mode, 2-space indent, single quotes, trailing commas.
- Comments explain *why*, not *what*. Don't restate the code.
- `npm run lint` must pass with 0 errors.
- `npm test` must pass.

## Releasing

Releases go through the [`softwarity/release-flow`](https://github.com/softwarity/release-flow) action. Never bump a version or write a version heading by hand.

1. Describe every change under `## NEXT RELEASE` in `RELEASE_NOTES.md` — one file for the whole repository.
2. Push to `main`. The *CI* workflow (`main.yml`) lints, tests and builds every package, then waits on the job **Release (approve to publish)**.
3. Approve that job (**Review deployments**). An empty comment is a `patch`; write `minor` or `major` otherwise. Not approving costs nothing, and a commit whose message contains `[skip release]` offers no release.
4. The job checks that every registry will take the release, then puts every package on the new version (`scripts/version-all.mjs`, the Quarkus poms and the Rust manifest included), bumps the root `package.json`, renames `## NEXT RELEASE` to the new version, and commits and tags `vX.Y.Z` on the runner. It then runs `scripts/publish.sh`, which publishes the Quarkus library to Maven Central first — the registry that can refuse — then the Rust crate to crates.io, then the npm packages. Only if that succeeds does it push the commit and the tags (`vX.Y.Z`, and `go/vX.Y.Z` for the Go module), and create the GitHub Release.

### Secrets

The repository needs, in **Settings → Secrets and variables → Actions**:

- `MAVEN_CENTRAL_TOKEN` (and the variable `MAVEN_CENTRAL_USERNAME`) — the Central Portal user token, for the `io.softwarity` namespace.
- `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` — the key the Maven artifacts are signed with.

They are set at the organisation level, as is the key of the App that pushes the release commit and the tags.

npm and crates.io need no secret: both trust `main.yml` in the `release` environment (**Settings → Trusted publishing** of each package on npmjs.com, **Settings → Trusted Publishing** of the crate on crates.io).
