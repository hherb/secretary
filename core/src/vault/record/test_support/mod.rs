//! Shared `#[cfg(test)]` fixtures for the record tests: construction
//! and raw-CBOR helpers, and the retained #547 owned-encoder oracle.

use crate::vault::record::*;

mod random;
pub(crate) use random::{random_record, TombstoneState};

// `canonical_sort_entries` / `encode_canonical_map` have no production
// caller left in the `record` module after #547 Task 4 (NOT `block.rs`
// either, as of #547 Task 5, which gave that file the same treatment the
// `record` module got in Task 4 — which is why both stay `pub` on
// `crate::vault::canonical` rather than being deleted). Both still have real
// production callers elsewhere in the crate, so their non-dead-code status
// does not depend on the `pub` path or on these test fixtures. Per ruling R11: an
// enumeration of the specific call sites is deliberately not kept
// here — it is a cached `grep` result, invalidated by any future task,
// and nothing checks it; it has been written wrong more than once. Read
// the callers directly (`grep -rn` for the function name) rather than
// trusting a list.
//
// The production `use super::canonical::{...}` in `record/mod.rs` deliberately no
// longer names them, so a plain `cargo build --release --workspace` (no
// `#[cfg(test)]` code compiled) does not warn `unused_imports`. Test code
// still needs both, for the retained owned-encoder oracle below and for
// the many negative-path decode tests that build a canonical entries
// list by hand.
use crate::vault::canonical::{canonical_sort_entries, encode_canonical_map};

// ---- Construction helpers --------------------------------------------

/// All-zeros 16-byte device UUID — deterministic for round-trip
/// equality checks.
pub(super) const ZERO_DEVICE_UUID: [u8; RECORD_UUID_LEN] = [0u8; RECORD_UUID_LEN];

/// Build a `RecordField` with a deterministic device UUID. Used as the
/// base for both straight-through round-trip tests and for negative-
/// path tests that mutate one piece of the encoded form.
pub(super) fn dummy_field(value: RecordFieldValue, last_mod: u64) -> RecordField {
    RecordField {
        value,
        last_mod,
        device_uuid: ZERO_DEVICE_UUID,
        unknown: BTreeMap::new(),
    }
}

/// Minimal valid record — empty `fields`, empty `tags`, live (no
/// tombstone). Useful as a base for tests that mutate one aspect.
pub(super) fn dummy_record() -> Record {
    Record {
        record_uuid: [0xab; RECORD_UUID_LEN],
        record_type: "login".to_string(),
        fields: BTreeMap::new(),
        tags: Vec::new(),
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_001,
        tombstone: false,
        tombstoned_at_ms: 0,
        unknown: BTreeMap::new(),
    }
}

/// Original sample record — full-shape, used by the smoke test (kept
/// because `roundtrip_full_record` constructs its own and the smoke
/// covers a slightly different shape).
pub(super) fn sample_record() -> Record {
    let mut fields = BTreeMap::new();
    fields.insert(
        "username".to_string(),
        RecordField {
            value: RecordFieldValue::Text("alice".into()),
            last_mod: 1_714_060_800_000,
            device_uuid: [1u8; RECORD_UUID_LEN],
            unknown: BTreeMap::new(),
        },
    );
    fields.insert(
        "totp_seed".to_string(),
        RecordField {
            value: RecordFieldValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef].into()),
            last_mod: 1_714_060_800_001,
            device_uuid: [1u8; RECORD_UUID_LEN],
            unknown: BTreeMap::new(),
        },
    );
    Record {
        record_uuid: [0xab; RECORD_UUID_LEN],
        record_type: "login".to_string(),
        fields,
        tags: vec!["work".to_string()],
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_002,
        tombstone: false,
        tombstoned_at_ms: 0,
        unknown: BTreeMap::new(),
    }
}

/// Encode a single CBOR `Value` to bytes via ciborium directly. Used
/// by negative-path tests that need to splice raw CBOR fragments into
/// hand-built maps without going through `encode_canonical_map` (which
/// would re-sort them).
pub(super) fn cbor_value_bytes(v: &Value) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(v, &mut buf).expect("ciborium encode of test Value");
    buf
}

/// Encode a list of `(key, value)` entries as a definite-length CBOR
/// map *without* canonical sorting. Length prefix uses ciborium's
/// shortest-form rules (so the only non-canonical aspect is key
/// order). For maps with up to 23 entries this produces `0xa0 + n`
/// followed by entries in the order given.
pub(super) fn cbor_map_bytes_unsorted(entries: &[(Value, Value)]) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries.to_vec()), &mut buf)
        .expect("ciborium encode of unsorted map");
    buf
}

/// Build a baseline canonical record-map entry list (the exact
/// `(key, value)` pairs the encoder would emit for `record`,
/// pre-canonical-sort). Used by tests that want to mutate one entry
/// (e.g. swap a u64 for a float) and re-emit canonically.
///
/// Built via [`owned_record_entries_for_test`], not the production
/// `record_to_canonical` — for two reasons, not one:
///
/// 1. **Type mismatch.** `record_to_canonical` returns a borrowing
///    [`CanonicalMap`], and these `Vec<(Value, Value)>`-mutating
///    negative-path tests need an OWNED, `ciborium::Value`-based entry
///    list to splice a hand-built float / tag / duplicate-key fragment
///    into — `CanonicalValue` has no arm for either forbidden node
///    type, by design (that is what makes it a canonical-CBOR-only
///    mirror). There is no `CanonicalMap`-based way to build these
///    fixtures at all, not merely an inconvenient one.
/// 2. **It is still the right baseline, not a fallback.** These callers
///    are DECODE-path tests: they assert that `decode` rejects a
///    specific malformed byte sequence, and the sequence's malformed
///    part is what the test cares about — the surrounding well-formed
///    entries only need to be SOME valid canonical encoding of
///    `record`, not specifically today's production encoding.
///    `record_to_canonical_matches_the_owned_encoder_byte_for_byte`
///    (in `encode/tests.rs`) is the test that carries the burden of proving
///    `owned_record_entries_for_test` and `record_to_canonical` agree
///    byte-for-byte on every well-formed record; once that holds, using
///    the oracle here is not a weaker substitute for production, it is
///    an equally valid witness of "a canonical encoding of `record`" —
///    the only property these tests need from it.
pub(super) fn record_entries_canonical(record: &Record) -> Vec<(Value, Value)> {
    let entries = owned_record_entries_for_test(record);
    canonical_sort_entries(&entries).expect("canonical_sort_entries")
}

/// Re-encode a list of entries as a canonical CBOR map (sorted).
pub(super) fn encode_entries_canonical(entries: &[(Value, Value)]) -> Vec<u8> {
    encode_canonical_map(entries).expect("encode_canonical_map")
}

// ---- #547 differential oracle: the pre-change owned encoder ----------
//
// A verbatim copy of the pre-Task-4 production trio
// (`record_to_entries` + `fields_to_value` + `field_to_entries`),
// deliberately kept `#[cfg(test)]` rather than deleted. It serves two
// purposes: (1) the byte-identity oracle for
// `record_to_canonical_matches_the_owned_encoder_byte_for_byte` (in
// `encode/tests.rs`),
// proving the borrowing rewrite changed no bytes; (2) the entries-list
// builder `record_entries_canonical` (above) needs, since that helper
// and the many negative-path decode tests built on it predate the
// borrowing rewrite and still need an owned, mutable `Vec<(Value,
// Value)>` to splice hand-built CBOR fragments into — something the
// production `record_to_canonical`'s borrowing `CanonicalMap` cannot
// provide. Do not delete this as dead code.
//
// Differs from the original only in error handling: `?` becomes
// `.expect(...)` on the two fallible `canonical_sort_entries` calls,
// because this is now a test-fixture builder called with well-formed
// `Record`s that cannot make those calls fail, not a fallible library
// function whose caller needs to propagate the error.

/// A verbatim copy of the pre-#547 `record_to_entries`. See the module
/// note above.
pub(super) fn owned_record_entries_for_test(record: &Record) -> Vec<(Value, Value)> {
    let mut entries: Vec<(Value, Value)> = Vec::new();

    entries.push((
        Value::Text(KEY_RECORD_UUID.into()),
        Value::Bytes(record.record_uuid.to_vec()),
    ));
    entries.push((
        Value::Text(KEY_RECORD_TYPE.into()),
        Value::Text(record.record_type.clone()),
    ));
    entries.push((
        Value::Text(KEY_FIELDS.into()),
        owned_fields_to_value_for_test(&record.fields),
    ));
    if !record.tags.is_empty() {
        entries.push((
            Value::Text(KEY_TAGS.into()),
            Value::Array(record.tags.iter().map(|t| Value::Text(t.clone())).collect()),
        ));
    }
    entries.push((
        Value::Text(KEY_CREATED_AT_MS.into()),
        Value::Integer(record.created_at_ms.into()),
    ));
    entries.push((
        Value::Text(KEY_LAST_MOD_MS.into()),
        Value::Integer(record.last_mod_ms.into()),
    ));
    if record.tombstone {
        entries.push((Value::Text(KEY_TOMBSTONE.into()), Value::Bool(true)));
    }
    if record.tombstoned_at_ms != 0 {
        entries.push((
            Value::Text(KEY_TOMBSTONED_AT_MS.into()),
            Value::Integer(record.tombstoned_at_ms.into()),
        ));
    }

    // Forward-compat: splice unknowns alongside known keys. The
    // canonical sort step in encode_canonical_map decides the final
    // byte order, so it does not matter whether unknowns are pushed
    // before or after the known entries.
    for (k, v) in &record.unknown {
        entries.push((Value::Text(k.clone()), v.0.clone()));
    }

    entries
}

/// A verbatim copy of the pre-#547 `fields_to_value`. See the module
/// note above `owned_record_entries_for_test`.
pub(super) fn owned_fields_to_value_for_test(fields: &BTreeMap<String, RecordField>) -> Value {
    let mut outer: Vec<(Value, Value)> = Vec::with_capacity(fields.len());
    for (fname, f) in fields {
        let inner = owned_field_entries_for_test(f);
        let sorted_inner = canonical_sort_entries(&inner).expect("canonical_sort_entries inner");
        outer.push((Value::Text(fname.clone()), Value::Map(sorted_inner)));
    }
    let sorted_outer = canonical_sort_entries(&outer).expect("canonical_sort_entries outer");
    Value::Map(sorted_outer)
}

/// A verbatim copy of the pre-#547 `field_to_entries` — including the
/// `s.expose().to_owned()` copy Task 4 exists to remove from
/// production. See the module note above
/// `owned_record_entries_for_test`.
pub(super) fn owned_field_entries_for_test(field: &RecordField) -> Vec<(Value, Value)> {
    let mut entries: Vec<(Value, Value)> = Vec::new();

    let value = match &field.value {
        RecordFieldValue::Text(s) => Value::Text(s.expose().to_owned()),
        RecordFieldValue::Bytes(b) => Value::Bytes(b.expose().to_vec()),
    };
    entries.push((Value::Text(KEY_VALUE.into()), value));
    entries.push((
        Value::Text(KEY_LAST_MOD.into()),
        Value::Integer(field.last_mod.into()),
    ));
    entries.push((
        Value::Text(KEY_DEVICE_UUID.into()),
        Value::Bytes(field.device_uuid.to_vec()),
    ));

    for (k, v) in &field.unknown {
        entries.push((Value::Text(k.clone()), v.0.clone()));
    }

    entries
}
