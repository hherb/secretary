//! Unit tests for the manifest per-array / per-entry parsers (§4.2).
//!
//! Moved verbatim out of the pre-split `manifest/tests.rs` (#564); shared
//! fixtures live in [`crate::vault::manifest::test_support`].
//!
//! Each test in the child modules pins one array parser's duplicate-key
//! rejection.
//!
//! **The three duplicate-VALUE tests build their bodies by surgery, not
//! by the encoder (#600).** They used to hand `encode_manifest` a
//! `Manifest` carrying the repeat, which worked only while the encoder
//! declined to enforce §4.2's writer half — the defect #600 closed. They
//! now encode a CONFORMANT manifest and plant the repeat in the bytes
//! with [`copy_entry_field`], which is how such a body would actually
//! reach a reader: off a disk or a peer, never out of this crate's own
//! encoder.
//!
//! Split by role out of one 885-line `tests.rs` (#813), each child
//! glob-importing the shared imports and fixture builders below:
//! `distinct_values` (the duplicate-VALUE tests and the `recipients`
//! exception), `duplicate_keys` (#573 repeated keys within one entry's
//! map), `missing_keys` (the `MissingField` sweep and its optional-key
//! mirror).

use crate::vault::manifest::test_support::{
    copy_entry_field, dummy_kdf_params, expect_rejected, unexpected, BodyArray,
};
use crate::vault::manifest::{
    decode_manifest, encode_manifest, Manifest, FORMAT_VERSION_V1, MANIFEST_VERSION_V1, SUITE_ID_V1,
};

use super::*;

// `BTreeMap` used to reach this module through `use super::*`, because the
// parser above declared its `unknown` bag as a bare
// `BTreeMap<String, UnknownValue>`. #589 moved that behind
// `slot::UnknownBag`, so the parent no longer imports it and this module,
// which still builds expected bags by hand, imports it directly.
use std::collections::BTreeMap;

mod distinct_values;
mod duplicate_keys;
mod missing_keys;

// ---- #573: duplicate keys WITHIN one entry's own map ------------------
//
// The three tests in `distinct_values.rs`
// (`rejects_duplicate_device_uuid_in_vector_clock`,
// `rejects_duplicate_block_uuid`, `rejects_duplicate_trash_uuid`) are a
// DIFFERENT property: two distinct ARRAY ENTRIES sharing a value
// (`device_uuid`, `block_uuid`) in their otherwise-valid maps. What
// follows is a repeated MAP KEY inside a single entry's own map —
// `device_uuid` appearing twice inside one `vector_clock` entry, not two
// `vector_clock` entries sharing a `device_uuid`. Do not conflate the
// two; they exercise different code paths (`parse_vector_clock` /
// `parse_blocks` / `parse_trash`'s post-loop duplicate-VALUE sweep vs.
// each single-entry parser's own per-key loop).
//
// `build_manifest_map_with_overrides` (test_support.rs) cannot express
// this: it always emits empty `vector_clock`/`blocks`/`trash` arrays, so
// there is no entry map to inject a duplicate key into. These builders
// hand-construct one entry's `Value::Map` directly, the same way #568's
// `a_manifest_with_a_repeated_key_is_rejected` /
// `a_manifest_with_a_repeated_unknown_key_is_rejected`
// (`decode/tests/rejection.rs`) hand-construct the top-level map.

/// A valid `vector_clock` entry map's two known-key entries.
fn vector_clock_entry_base_entries() -> Vec<(Value, Value)> {
    let entries = vec![
        (
            Value::Text(KEY_DEVICE_UUID.into()),
            Value::Bytes([0x33; UUID_LEN].to_vec()),
        ),
        (Value::Text(KEY_COUNTER.into()), Value::Integer(7u64.into())),
    ];
    assert_census(&entries, 2, "parse_vector_clock_entry");
    entries
}

/// A valid `vector_clock` entry map with `repeated`'s key/value pair
/// appended a second time.
fn vector_clock_entry_value_with_duplicate(repeated: &'static str) -> Value {
    let mut entries = vector_clock_entry_base_entries();
    let dup = entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == repeated))
        .expect("repeated must be one of this entry's own keys")
        .clone();
    entries.push(dup);
    Value::Map(entries)
}

/// A valid `kdf_params` map's four known-key entries.
fn kdf_params_base_entries() -> Vec<(Value, Value)> {
    let k = dummy_kdf_params();
    let entries = vec![
        (
            Value::Text(KEY_MEMORY_KIB.into()),
            Value::Integer(u64::from(k.memory_kib).into()),
        ),
        (
            Value::Text(KEY_ITERATIONS.into()),
            Value::Integer(u64::from(k.iterations).into()),
        ),
        (
            Value::Text(KEY_PARALLELISM.into()),
            Value::Integer(u64::from(k.parallelism).into()),
        ),
        (Value::Text(KEY_SALT.into()), Value::Bytes(k.salt.to_vec())),
    ];
    assert_census(&entries, 4, "parse_kdf_params");
    entries
}

/// A valid `kdf_params` map with `repeated`'s key/value pair appended a
/// second time.
fn kdf_params_value_with_duplicate(repeated: &'static str) -> Value {
    let mut entries = kdf_params_base_entries();
    let dup = entries
        .iter()
        .find(|(kk, _)| matches!(kk, Value::Text(s) if s == repeated))
        .expect("repeated must be one of this entry's own keys")
        .clone();
    entries.push(dup);
    Value::Map(entries)
}

/// The known-key census each fixture builder below encodes.
///
/// **What this catches and what it does not**, because the wider reading is
/// wrong. It reds when a builder's own entry list drifts from the count the
/// sweeps were written against — i.e. when someone edits the builder. It is
/// NOT a tripwire on the parser's match arms: adding a new arm to
/// `parse_block_entry` changes nothing here.
///
/// For a *required* key that is self-correcting anyway — the parser would
/// report `MissingField` against the unchanged fixture and every test using
/// it reds at once. For an *optional* key nothing reds, and that shape is
/// live rather than hypothetical: `parse_trash_entry` already has two
/// (`fingerprint`, `purged_at_ms`). Adding a third means updating the count
/// here by hand.
fn assert_census(entries: &[(Value, Value)], expected: usize, parser: &str) {
    assert_eq!(
        entries.len(),
        expected,
        "{parser}'s fixture is expected to carry all {expected} known keys; \
         a change here means the arm census moved and the sweeps below need \
         the new key"
    );
}

/// A valid `blocks` entry map's eight known-key entries, in no particular
/// order — `parse_block_entry` dispatches by key text, not position.
fn block_entry_base_entries() -> Vec<(Value, Value)> {
    let entries = vec![
        (
            Value::Text(KEY_BLOCK_UUID.into()),
            Value::Bytes([0xb1; UUID_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_BLOCK_NAME.into()),
            Value::Text("logins".to_string()),
        ),
        (
            Value::Text(KEY_FINGERPRINT.into()),
            Value::Bytes([0xff; BLOCK_FINGERPRINT_LEN].to_vec()),
        ),
        (Value::Text(KEY_RECIPIENTS.into()), Value::Array(Vec::new())),
        (
            Value::Text(KEY_VECTOR_CLOCK_SUMMARY.into()),
            Value::Array(Vec::new()),
        ),
        (
            Value::Text(KEY_SUITE_ID.into()),
            Value::Integer(u64::from(SUITE_ID_V1).into()),
        ),
        (
            Value::Text(KEY_CREATED_AT_MS.into()),
            Value::Integer(1u64.into()),
        ),
        (
            Value::Text(KEY_LAST_MOD_MS.into()),
            Value::Integer(2u64.into()),
        ),
    ];
    assert_census(&entries, 8, "parse_block_entry");
    entries
}

fn block_entry_value_with_duplicate(repeated: &'static str) -> Value {
    let mut entries = block_entry_base_entries();
    let dup = entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == repeated))
        .expect("repeated must be one of this entry's own keys")
        .clone();
    entries.push(dup);
    Value::Map(entries)
}

/// A valid `blocks` entry map with `unknown_key` (a forward-compat key
/// outside the fixed §4.2 shape) present twice.
fn block_entry_value_with_duplicate_unknown(unknown_key: &str) -> Value {
    let mut entries = block_entry_base_entries();
    entries.push((
        Value::Text(unknown_key.to_string()),
        Value::Integer(1u64.into()),
    ));
    entries.push((
        Value::Text(unknown_key.to_string()),
        Value::Integer(2u64.into()),
    ));
    Value::Map(entries)
}

/// A valid `trash` entry map's five known-key entries.
fn trash_entry_base_entries() -> Vec<(Value, Value)> {
    let entries = vec![
        (
            Value::Text(KEY_BLOCK_UUID.into()),
            Value::Bytes([0xde; UUID_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_TOMBSTONED_AT_MS.into()),
            Value::Integer(1u64.into()),
        ),
        (
            Value::Text(KEY_TOMBSTONED_BY.into()),
            Value::Bytes([0xaa; UUID_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_FINGERPRINT.into()),
            Value::Bytes([0xcd; BLOCK_FINGERPRINT_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_PURGED_AT_MS.into()),
            Value::Integer(3u64.into()),
        ),
    ];
    assert_census(&entries, 5, "parse_trash_entry");
    entries
}

fn trash_entry_value_with_duplicate(repeated: &'static str) -> Value {
    let mut entries = trash_entry_base_entries();
    let dup = entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == repeated))
        .expect("repeated must be one of this entry's own keys")
        .clone();
    entries.push(dup);
    Value::Map(entries)
}

/// A valid `trash` entry map with `unknown_key` present twice.
fn trash_entry_value_with_duplicate_unknown(unknown_key: &str) -> Value {
    let mut entries = trash_entry_base_entries();
    entries.push((
        Value::Text(unknown_key.to_string()),
        Value::Integer(1u64.into()),
    ));
    entries.push((
        Value::Text(unknown_key.to_string()),
        Value::Integer(2u64.into()),
    ));
    Value::Map(entries)
}

/// The four `*_value_with_duplicate` builders above all APPEND the repeated
/// pair, so the duplicate always sits at the last index of the entry list.
/// Deriving the expectation from the built value rather than hardcoding it
/// keeps these assertions correct if a builder gains a key.
///
/// `DuplicateKey`'s `index` had no assertion anywhere in the tree until the
/// #584 review — every test matched it as `..`. A producer reporting a
/// hardcoded `0`, an outer loop's variable, or an off-by-one was undetectable.
fn last_index_of(v: &Value) -> usize {
    match v {
        Value::Map(entries) => entries.len() - 1,
        other => panic!("expected a map, got {other:?}"),
    }
}

/// `entries` with the single pair named by `dropped` removed.
///
/// Asserts the key was present *exactly once* first, so a sweep that names a
/// key the fixture does not carry fails loudly instead of silently testing
/// the unmodified map — which would pass, because the unmodified map parses.
fn without_key(mut entries: Vec<(Value, Value)>, dropped: &str) -> Vec<(Value, Value)> {
    let before = entries.len();
    entries.retain(|(k, _)| !matches!(k, Value::Text(s) if s == dropped));
    assert_eq!(
        entries.len(),
        before - 1,
        "{dropped} must be present exactly once for its removal to be the \
         thing under test"
    );
    entries
}

/// The text of a fixture entry's key.
fn text_key(k: &Value) -> String {
    match k {
        Value::Text(s) => s.clone(),
        other => panic!("non-text fixture key: {other:?}"),
    }
}
