#!/usr/bin/env bash
# Publishes one release everywhere: run by softwarity/release-flow (its `publish`
# input) once the release commit and tag exist on the runner, before anything is
# pushed. A failure here pushes nothing - no tag, no GitHub Release, no commit.
#
# Maven Central first, once quarkus/ exists: it is the registry that validates what
# it is given (signatures, javadoc, pom metadata) and can refuse. npm takes whatever
# it is handed, and no registry gives a version back.
set -euo pipefail

echo "Publishing ${RELEASE_VERSION} (${RELEASE_TAG})"

if [ -f quarkus/pom.xml ]; then
  (cd quarkus && ./mvnw -B -Prelease -DskipTests deploy)
fi

# crates.io checks the manifest and builds the crate before taking it. Without a
# token the other registries still get their release: the crate is skipped, out loud.
if [ -n "${CARGO_REGISTRY_TOKEN:-}" ]; then
  (cd rust && cargo publish --locked)
else
  echo "::warning::CARGO_REGISTRY_TOKEN is not set: the Rust crate ${RELEASE_VERSION} is NOT published on crates.io"
fi

npm publish --workspace @softwarity/css-granted
npm publish --workspace @softwarity/nestjs-granted
