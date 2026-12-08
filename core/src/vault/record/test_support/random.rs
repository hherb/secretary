//! The shared randomised record generator (`random_record`).

use crate::vault::record::*;

/// The three well-formed states of `(tombstone, tombstoned_at_ms)` —
/// see `Record::tombstoned_at_ms`'s doc for the invariants that make
/// this an enum rather than two independent bools. `tombstone == true`
/// FORCES `tombstoned_at_ms == last_mod_ms`, so only three of the four
/// `(bool, bool)` combinations are ever well-formed; naming them
/// instead of exposing two raw bools makes the fourth, invalid one
/// unconstructible by a caller of `random_record` rather than merely
/// undocumented.
///
/// `pub(crate)`, re-exported through `test_support/mod.rs` and then
/// `record/mod.rs` (#547 Task 5 fix round 1): a caller needs to name these
/// variants to drive [`random_record`], and `block.rs`'s own differential
/// test is exactly that caller — see the comment on the `record/mod.rs`
/// re-export for why widening this (same-crate, `#[cfg(test)]` only) is
/// safe.
#[derive(Clone, Copy, Debug)]
pub(crate) enum TombstoneState {
    /// Never tombstoned: `tombstone == false`, `tombstoned_at_ms == 0`
    /// (both omitted from the wire — §6.3 / §11.3 defaults).
    Live,
    /// Tombstoned, then resurrected by a later live edit:
    /// `tombstone == false` (omitted) but `tombstoned_at_ms != 0`
    /// (present — the death clock survives resurrection, §11.3). A
    /// REAL CRDT state, and the one a fixture that only ever couples
    /// `tombstone` and `tombstoned_at_ms` to the same flag can never
    /// reach: it needs `tombstone == false` and
    /// `tombstoned_at_ms != 0` simultaneously.
    Resurrected,
    /// Currently tombstoned: `tombstone == true` and
    /// `tombstoned_at_ms == last_mod_ms` (both present on the wire).
    Tombstoned,
}

/// A record with randomly-generated content in every field, including a
/// forward-compat unknown at both record and field level.
///
/// `tags_present` and `tombstone_state` are independent parameters —
/// deliberately not a single coupled flag. Each of `tags`, `tombstone`
/// and `tombstoned_at_ms` has its own §6.3 "absent on the wire when
/// default" conditional in `record_to_canonical`, and a fixture that
/// only ever drives them together cannot catch a bug where one guard
/// is cross-wired to another's field (e.g. gating `tombstone` on
/// `tombstoned_at_ms != 0` instead of on `record.tombstone` itself) —
/// under a coupled fixture the two conditions are always equal, so the
/// swap is byte-invisible. The differential test (`encode/tests.rs`) loops over
/// every `(tags_present, tombstone_state)` combination for exactly
/// this reason; see its own doc, whose inlined note records the
/// mutation check. (That read "see the mutation check recorded in
/// `task-4-report.md`'s fix-round-1 section" until the #575 review —
/// the per-task SDD reports live under a gitignored `.superpowers/`
/// and are not in the repo, so the pointer could not be followed.)
///
/// Random rather than literal per the repo's test convention: hardcoded
/// crypto-shaped byte arrays trip CodeQL. Uses `rand_core::OsRng` (a
/// direct, non-dev `secretary-core` dependency) rather than the `rand`
/// crate's own `OsRng`, which in the resolved `rand` 0.9 /
/// `rand_core` 0.9 implements only `TryRngCore`, not `RngCore` — see
/// `secret_panic_safety.rs`'s `getrandom_fill` for the same
/// already-documented substitution.
///
/// `pub(crate)`, re-exported through `test_support/mod.rs` and then
/// `record/mod.rs` (#547 Task 5 fix round 1): originally `block.rs`'s own
/// differential test duplicated a much smaller, ASCII-only local generator
/// rather than reuse this one, on the theory that "record.rs's fixture
/// already covers record-level edge cases exhaustively." Review caught the
/// category error — that duplicate compared *parse-then-reserialize*
/// against *inline embedding*, a different transformation from the one THIS fixture is built to
/// stress (`record_to_canonical` vs. the owned encoder), so this
/// fixture's adversarial properties (the byte-length-vs-char-count
/// multi-byte key pair, the 23/24-byte boundary pair, unknowns, tags,
/// non-`Live` tombstone states) never actually ran through the block
/// path. One shared generator so the two cannot drift, per the
/// original task brief's stated preference.
pub(crate) fn random_record(
    rng: &mut impl rand_core::RngCore,
    tags_present: bool,
    tombstone_state: TombstoneState,
) -> Record {
    let mut record_uuid = [0u8; RECORD_UUID_LEN];
    rng.fill_bytes(&mut record_uuid);
    let mut device_uuid = [0u8; RECORD_UUID_LEN];
    rng.fill_bytes(&mut device_uuid);
    let mut other_device_uuid = [0u8; RECORD_UUID_LEN];
    rng.fill_bytes(&mut other_device_uuid);
    let mut secret_bytes = vec![0u8; 64];
    rng.fill_bytes(&mut secret_bytes);
    let mut record_unknown_bytes = vec![0u8; 8];
    rng.fill_bytes(&mut record_unknown_bytes);
    let mut field_unknown_bytes = vec![0u8; 5];
    rng.fill_bytes(&mut field_unknown_bytes);

    let mut fields = BTreeMap::new();
    // "password": 8 bytes — a field name whose byte length differs from
    // "k" below, so the canonical length-then-lex key sort is actually
    // exercised (it differs from `BTreeMap`'s `String` order only for
    // keys of unequal byte length).
    let mut password_unknown = BTreeMap::new();
    password_unknown.insert(
        "x_field_ext".to_string(),
        UnknownValue(Value::Bytes(field_unknown_bytes)),
    );
    fields.insert(
        "password".to_string(),
        RecordField {
            value: RecordFieldValue::Text(SecretString::new(format!("pw-{:016x}", rng.next_u64()))),
            last_mod: rng.next_u64() >> 16,
            device_uuid,
            unknown: password_unknown,
        },
    );
    // "k": 1 byte — deliberately a different byte length from
    // "password" (8 bytes), and `RecordFieldValue::Bytes` where the
    // first field is `::Text`, so both value arms round-trip through
    // the differential.
    fields.insert(
        "k".to_string(),
        RecordField {
            value: RecordFieldValue::Bytes(SecretBytes::new(secret_bytes)),
            last_mod: rng.next_u64() >> 16,
            device_uuid: other_device_uuid,
            unknown: BTreeMap::new(),
        },
    );
    // A 2-byte ASCII field name. On its own this would prove nothing
    // about byte-vs-char sorting — it is the PAIRING with "日" just
    // below that matters; see that field's comment.
    fields.insert(
        "ab".to_string(),
        RecordField {
            value: RecordFieldValue::Text(SecretString::new(format!("ab-{:x}", rng.next_u64()))),
            last_mod: rng.next_u64() >> 16,
            device_uuid,
            unknown: BTreeMap::new(),
        },
    );
    // A multi-byte UTF-8 field name ("日" — 1 char, 3 bytes). Paired
    // with "ab" above (2 bytes, 2 chars), this is what actually proves
    // the sort compares BYTE length, not char count: under byte length,
    // "ab"(2) < "日"(3); under char COUNT, "日"(1 char) < "ab"(2 chars)
    // — a genuine order flip, which the differential test's
    // independently-implemented oracle sort would then disagree with
    // byte-for-byte. Without "ab", this field alone does NOT pin the
    // property: "k" above (1 byte, 1 char) and "日" (3 bytes, 1 char)
    // TIE under char-count and fall through to the same bytewise
    // tie-break either comparator reaches, so a char-count regression
    // would have been invisible to a fixture containing only "k" and
    // "日" (a defect an earlier version of this comment did not
    // notice — the property IS separately pinned by
    // `map_key_sort_crosses_head_length_boundary_and_uses_byte_not_char_length`
    // in `vault::canonical::value`'s test module, which is where the
    // earlier version's claim actually held). That citation named
    // `canonical_value_equivalence.rs` until the #560 review; this
    // branch deleted that file and moved the test into `value.rs`,
    // leaving the pointer dangling while the test itself was fine.
    fields.insert(
        "\u{65e5}".to_string(),
        RecordField {
            value: RecordFieldValue::Text(SecretString::new(format!("note-{:x}", rng.next_u64()))),
            last_mod: rng.next_u64() >> 16,
            device_uuid,
            unknown: BTreeMap::new(),
        },
    );
    // A 24-byte field name, crossing the CBOR text-head 23→24 boundary
    // (one-byte head vs. two-byte head), paired with a 23-byte name so
    // both sides of the boundary are present in one record.
    fields.insert(
        "b".repeat(23),
        RecordField {
            value: RecordFieldValue::Text(SecretString::new(format!("v23-{:x}", rng.next_u64()))),
            last_mod: rng.next_u64() >> 16,
            device_uuid,
            unknown: BTreeMap::new(),
        },
    );
    fields.insert(
        "c".repeat(24),
        RecordField {
            value: RecordFieldValue::Text(SecretString::new(format!("v24-{:x}", rng.next_u64()))),
            last_mod: rng.next_u64() >> 16,
            device_uuid,
            unknown: BTreeMap::new(),
        },
    );

    let mut record_unknown = BTreeMap::new();
    record_unknown.insert(
        "x_record_ext".to_string(),
        UnknownValue(Value::Text(format!("ext-{:x}", rng.next_u64()))),
    );
    record_unknown.insert(
        "x_record_ext_bytes".to_string(),
        UnknownValue(Value::Bytes(record_unknown_bytes)),
    );

    let last_mod_ms = rng.next_u64() >> 16;
    // Invariants from `Record::tombstoned_at_ms`'s doc: `tombstone ==
    // true` forces `tombstoned_at_ms == last_mod_ms`; the `Resurrected`
    // arm picks a nonzero value strictly before `last_mod_ms`, matching
    // "preserved unchanged" across a resurrecting edit (§11.3).
    let (tombstone, tombstoned_at_ms) = match tombstone_state {
        TombstoneState::Live => (false, 0),
        TombstoneState::Resurrected => {
            let earlier = last_mod_ms
                .saturating_sub(1 + (rng.next_u64() % 1_000_000))
                .max(1);
            (false, earlier)
        }
        TombstoneState::Tombstoned => (true, last_mod_ms),
    };
    Record {
        record_uuid,
        record_type: "login".to_string(),
        fields,
        tags: if tags_present {
            vec!["work".to_string(), "a".to_string()]
        } else {
            Vec::new()
        },
        created_at_ms: rng.next_u64() >> 16,
        last_mod_ms,
        tombstone,
        tombstoned_at_ms,
        unknown: record_unknown,
    }
}
