#!/usr/bin/env bash
# macOS-host Swift smoke runner for the secretary uniffi bindings.
#
# Pipeline:
#   1. cargo build the uniffi cdylib (the `ffi-runner` profile).
#   2. cargo run --bin uniffi-bindgen to emit Swift bindings.
#   3. swiftc the bindings + main.swift into a single binary.
#   4. Run the binary with DYLD_LIBRARY_PATH pointing at the cdylib.
#
# Run from anywhere — the script resolves paths relative to itself.
# Exits 0 if every assertion passes, non-zero (with diagnostics) otherwise.
set -euo pipefail

# --- Path resolution (script-relative so callers can invoke from anywhere) ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
REPO_ROOT="$(cd "$CRATE_DIR/../.." && pwd)"
BINDINGS_DIR="$CRATE_DIR/bindings/swift"
# The `ffi-runner` profile (root Cargo.toml) is release without the strip
# Xcode 27's ld and dyld reject (#728).
CARGO_PROFILE="ffi-runner"
TARGET_DIR="$REPO_ROOT/target/$CARGO_PROFILE"
CDYLIB="$TARGET_DIR/libsecretary_ffi_uniffi.dylib"
BIN_OUT="$SCRIPT_DIR/secretary_smoke"

# B.2: smoke runner reads golden vault fixtures from the repo's
# core/tests/data/ tree. Exported so main.swift can resolve the
# fixture path at runtime without hard-coding it (and so the same
# fixture set is the single source of truth shared with the bridge
# crate's tests, the pytest suite, and the Kotlin smoke runner).
export SECRETARY_GOLDEN_VAULT_DIR="$REPO_ROOT/core/tests/data"

# --- Sanity: macOS + swiftc available ---
if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: this smoke runner targets macOS hosts (got $(uname -s))" >&2
    exit 2
fi
if ! command -v swiftc >/dev/null 2>&1; then
    echo "ERROR: swiftc not found in PATH (install Xcode or the Swift toolchain)" >&2
    exit 2
fi

# --- Step 1: cargo build the cdylib ---
echo "==> cargo build --profile $CARGO_PROFILE -p secretary-ffi-uniffi"
(cd "$REPO_ROOT" && cargo build --profile "$CARGO_PROFILE" -p secretary-ffi-uniffi)

if [[ ! -f "$CDYLIB" ]]; then
    echo "ERROR: cdylib not produced at $CDYLIB" >&2
    exit 3
fi

# --- Step 2: regenerate Swift bindings (idempotent — safe on every run) ---
# `--features cli` enables the in-crate uniffi-bindgen binary (gated by
# `required-features = ["cli"]` so it stays out of default cdylib builds).
# `--profile "$CARGO_PROFILE"` matches step 1's profile so cargo reuses
# the compiled uniffi + transitive deps instead of recompiling them under
# the dev profile — bindgen itself doesn't need optimization, but profile
# parity saves a multi-minute second compile of the dependency tree.
echo "==> uniffi-bindgen generate (Swift)"
mkdir -p "$BINDINGS_DIR"
(cd "$REPO_ROOT" && cargo run --profile "$CARGO_PROFILE" --features cli -p secretary-ffi-uniffi \
    --bin uniffi-bindgen -- generate \
    --library "$CDYLIB" \
    --language swift \
    --out-dir "$BINDINGS_DIR")

# --- Step 3: swiftc the bindings + smoke runner ---
# - `-fmodule-map-file` registers the generated modulemap as a Clang
#   module so `import secretaryFFI` in the bindings resolves.
# - `-L`/`-lsecretary_ffi_uniffi` links the cdylib at compile time.
# - `-rpath @loader_path/...` would let the binary find the dylib at
#   runtime without DYLD_LIBRARY_PATH, but for a smoke runner we just
#   set the env var below and keep the link line simple.
# - The Smoke* sibling files were split out per issue #72 to keep each
#   file under the 500-LOC guideline. Order is irrelevant — Swift
#   compiles all source files as a single module.
echo "==> swiftc smoke runner"
swiftc \
    -O \
    -I "$BINDINGS_DIR" \
    -L "$TARGET_DIR" \
    -lsecretary_ffi_uniffi \
    -Xcc -fmodule-map-file="$BINDINGS_DIR/secretaryFFI.modulemap" \
    "$BINDINGS_DIR/secretary.swift" \
    "$SCRIPT_DIR/SmokeHelpers.swift" \
    "$SCRIPT_DIR/SmokeBytesIn.swift" \
    "$SCRIPT_DIR/SmokeFolderIn.swift" \
    "$SCRIPT_DIR/SmokeReadBlock.swift" \
    "$SCRIPT_DIR/SmokeSaveBlock.swift" \
    "$SCRIPT_DIR/SmokeRecordEdit.swift" \
    "$SCRIPT_DIR/SmokeBlockCrud.swift" \
    "$SCRIPT_DIR/SmokeShareBlock.swift" \
    "$SCRIPT_DIR/SmokeTrashRestore.swift" \
    "$SCRIPT_DIR/SmokeDeviceSlot.swift" \
    "$SCRIPT_DIR/SmokeSync.swift" \
    "$SCRIPT_DIR/main.swift" \
    -o "$BIN_OUT"

# --- Step 4: execute ---
echo "==> running $BIN_OUT"
DYLD_LIBRARY_PATH="$TARGET_DIR" "$BIN_OUT"
