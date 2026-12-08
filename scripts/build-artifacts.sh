#!/usr/bin/env bash
# Build every Lambda artifact that exists in the repo into dist/.
# Used by ci.yml, deploy.yml, and locally. Each artifact is skipped (with a
# message) if its source doesn't exist yet, so this script is safe to run in
# early phases.
#
# Rust Lambdas: cargo-lambda, arm64 (Graviton), release.
# Ruby Lambdas: gems vendored for the Lambda Ruby runtime. The local/CI Ruby
#   minor version MUST match the Lambda runtime (ruby4.0) because Bundler
#   vendors into vendor/bundle/ruby/<abi>/ and Lambda only puts its own ABI
#   dir on GEM_PATH. Gems with native extensions are not supported by this
#   path (they would be built for the build host, not aarch64 Lambda).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
LAMBDA_RUBY_ABI="4.0"

rm -rf "$DIST"
mkdir -p "$DIST"

# ---------------------------------------------------------------- Rust
rust_lambdas=(analyzer)
for crate in "${rust_lambdas[@]}"; do
  if [[ ! -f "$ROOT/crates/$crate/Cargo.toml" ]]; then
    echo "skip: crates/$crate does not exist yet"
    continue
  fi
  echo "build: $crate (cargo lambda, arm64)"
  (cd "$ROOT" && cargo lambda build --release --arm64 --output-format zip -p "oxblood-$crate")
  cp "$ROOT/target/lambda/oxblood-$crate/bootstrap.zip" "$DIST/$crate.zip"
done

# ---------------------------------------------------------------- Harness
# Plain x86_64 Linux executable for the rules pipeline's CodeBuild projects.
# Built through cargo-lambda so it links against an old enough glibc to run on
# the CodeBuild image regardless of the build host.
if [[ -f "$ROOT/crates/harness/Cargo.toml" ]]; then
  echo "build: harness (x86_64)"
  (cd "$ROOT" && cargo lambda build --release --x86-64 -p oxblood-harness)
  cp "$ROOT/target/lambda/oxblood-harness/bootstrap" "$DIST/harness"
else
  echo "skip: crates/harness does not exist yet"
fi

# ---------------------------------------------------------------- Ruby
shopt -s nullglob
gemfiles=("$ROOT"/lambdas/*/Gemfile)
if (( ${#gemfiles[@]} == 0 )); then
  echo "skip: no Ruby Lambdas under lambdas/ yet"
else
  ruby_abi="$(ruby -e 'print RUBY_VERSION.split(".")[0,2].join(".")')"
  if [[ "$ruby_abi" != "$LAMBDA_RUBY_ABI" ]]; then
    echo "error: Ruby $ruby_abi on PATH, Lambda runtime is ruby$LAMBDA_RUBY_ABI" >&2
    exit 1
  fi
  for gemfile in "${gemfiles[@]}"; do
    dir="$(dirname "$gemfile")"
    name="$(basename "$dir")"
    echo "build: $name (ruby$LAMBDA_RUBY_ABI, vendored gems)"
    stage="$(mktemp -d)"
    # Copy only what ships: handler code, lib/, Gemfile + lock. No specs.
    cp "$dir"/Gemfile "$dir"/Gemfile.lock "$stage"/
    cp "$dir"/*.rb "$stage"/ 2>/dev/null || true
    [[ -d "$dir/lib" ]] && cp -r "$dir/lib" "$stage"/
    (
      cd "$stage"
      BUNDLE_APP_CONFIG="$stage/.bundle" bundle config set --local deployment true
      BUNDLE_APP_CONFIG="$stage/.bundle" bundle config set --local path vendor/bundle
      BUNDLE_APP_CONFIG="$stage/.bundle" bundle config set --local without "development test"
      BUNDLE_APP_CONFIG="$stage/.bundle" bundle install --quiet
      rm -rf .bundle vendor/bundle/ruby/*/cache
      # Deterministic-ish zip: fixed order, no extra attributes.
      find . -type f | LC_ALL=C sort | zip -q -X -@ "$DIST/$name.zip"
    )
    rm -rf "$stage"
  done
fi

echo "artifacts:"
ls -la "$DIST"
( cd "$DIST" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + ) > "$DIST/SHA256SUMS" || true
