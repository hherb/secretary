#!/bin/bash
# techdebt-gate.sh — the local mirror of the Rust/Python jobs CI requires on
# its Linux leg (rust-lint.yml + test.yml), for the techdebt-loop worker.
#
# It exists because the worker's permission allowlist matches on command
# PREFIX: `RUSTDOCFLAGS=-D warnings cargo doc` can never be allowlisted, so
# the env the gate needs is baked in here. Platform jobs (desktop vitest,
# iOS/Android host, Swift/Kotlin conformance, macOS legs) are NOT here — the
# worker runs those only when its change touches that platform.
# Keep the steps in step with the workflows; scripts/check-ci-wiring.py
# lists the gates CI must keep.
#
# Run from anywhere inside a checkout or worktree: scripts/techdebt-gate.sh
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

step() { echo "== techdebt-gate: $*"; }

step fmt
cargo fmt --all --check

step clippy
cargo clippy --release --locked --workspace --tests -- -D warnings
cargo clippy --release --locked -p secretary-core \
  --features differential-replay --tests -- -D warnings

step rustdoc
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked --workspace --document-private-items

step "build + differential replay"
cargo build --release --locked --workspace
cargo test --release --locked -p secretary-core \
  --features differential-replay --test differential_replay

step "ffi-py pytest"
uv run --locked --reinstall-package secretary-ffi-py --directory ffi/secretary-ffi-py pytest

step "hygiene guards (--self-test first)"
for g in ffi/scripts/check-lean-binding.sh \
         ios/scripts/check-public-log-hygiene.sh \
         android/scripts/check-log-hygiene.sh \
         scripts/check-secret-slot-hygiene.sh; do
  bash "$g" --self-test
  bash "$g"
done
for g in scripts/check-error-payload-hygiene.py \
         scripts/check-test-support-placement.py \
         scripts/check-ci-wiring.py; do
  uv run "$g" --self-test
  uv run "$g"
done

step "clean-room conformance"
uv run core/tests/python/conformance.py

# Last on purpose: the file-watcher tests can fail on the host alone (#616), and
# a failure here must not stop any other stage from running.
step "workspace tests"
cargo test --release --locked --workspace

echo "techdebt-gate: all green"
