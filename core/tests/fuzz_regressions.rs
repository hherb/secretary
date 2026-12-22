//! Replays committed fuzz crash repros through their respective decoders
//! and asserts no panic. Each input lives in
//! `core/tests/data/fuzz_regressions/<target>/`. The contract is "must
//! not panic" — `Err` returns are accepted; the whole point of a fuzz
//! regression is that an attacker-supplied byte sequence must never
//! crash a process.
//!
//! ## Scope: panic-bounds only
//!
//! The contract is *panic-bounds*, not *time-bounds* or *memory-bounds*.
//! That distinction matters for the `slow-unit-*` artifacts pinned under
//! `vault_toml/`: libFuzzer flagged those for taking longer than its
//! per-execution time threshold, but reproducing them against current
//! main shows the parser returning in milliseconds (see PR #11 commit
//! `499da04`'s message for the empirical replay measurements). They are
//! pinned here as defense-in-depth against a future regression that
//! turns the same input into a *panic* — if the slow-down resurfaces,
//! this loop won't catch it. A `Duration::from_millis(...)` assertion
//! could be added later, but pinning a wall-clock value without a
//! reproducible underlying bug is gold-plating, so we deliberately don't.
//!
//! The same applies to the `oom-*` artifacts under `contact_card/`:
//! libFuzzer flagged those when per-process RSS drifted across its
//! default 2 GB threshold during multi-million-exec sessions, but
//! single-input replay finishes in 0–1 ms with no allocation pressure
//! (`from_canonical_cbor(&[])` returns `Err(EOF)` immediately, never
//! reaching an allocation path). The drift is ASAN bookkeeping
//! (quarantine zone, instrumentation tables) accumulating across
//! executions, not the decoder — empirically logarithmic, not linear:
//! a 5M-exec run from the existing corpus measured peak RSS 1190 MB
//! with the per-Mexec slope falling ~50× between exec 1e4 and exec 5e6.
//! Pinned on the same panic-bounds rationale as the slow-units:
//! defense-in-depth against a future regression that turns these
//! inputs into a real panic.
//!
//! See docs/superpowers/specs/2026-04-30-fuzz-harness-design.md §
//! "Regression mechanics".

use std::fs;
use std::path::PathBuf;

fn replay_dir<F: Fn(&[u8])>(target: &str, decoder: F) {
    // CARGO_MANIFEST_DIR resolves to `core/` at compile time. Anchoring on it
    // makes the test cwd-independent (cargo test sets cwd to the package root
    // by default, but explicit anchoring removes that as a hidden requirement).
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/fuzz_regressions")
        .join(target);
    for entry in fs::read_dir(&dir).expect("regression dir exists") {
        let entry = entry.expect("readable dir entry");
        let path = entry.path();
        // Skip the .gitkeep placeholder.
        if path.file_name().and_then(|s| s.to_str()) == Some(".gitkeep") {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let bytes = fs::read(&path).expect("read regression input");
        // Must not panic. Result is intentionally discarded.
        decoder(&bytes);
    }
}

#[test]
fn vault_toml_regressions_no_panic() {
    replay_dir("vault_toml", |bytes| {
        if let Ok(s) = std::str::from_utf8(bytes) {
            let _ = secretary_core::unlock::vault_toml::decode(s);
        }
    });
}

#[test]
fn record_regressions_no_panic() {
    replay_dir("record", |bytes| {
        let _ = secretary_core::vault::record::decode(bytes);
    });
}

#[test]
fn contact_card_regressions_no_panic() {
    replay_dir("contact_card", |bytes| {
        let _ = secretary_core::identity::card::ContactCard::from_canonical_cbor(bytes);
    });
}

#[test]
fn bundle_file_regressions_no_panic() {
    replay_dir("bundle_file", |bytes| {
        let _ = secretary_core::unlock::bundle_file::decode(bytes);
    });
}

#[test]
fn manifest_file_regressions_no_panic() {
    replay_dir("manifest_file", |bytes| {
        let _ = secretary_core::vault::manifest::decode_manifest_file(bytes);
    });
}

#[test]
fn manifest_body_regressions_no_panic() {
    replay_dir("manifest_body", |bytes| {
        let _ = secretary_core::vault::manifest::decode_manifest(bytes);
    });
}

#[test]
fn block_file_regressions_no_panic() {
    replay_dir("block_file", |bytes| {
        let _ = secretary_core::vault::block::decode_block_file(bytes);
    });
}
