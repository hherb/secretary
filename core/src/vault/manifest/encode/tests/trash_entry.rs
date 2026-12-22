//! `TrashEntry`'s optional-key discipline: `fingerprint` (#293) and
//! `purged_at_ms` (#399) round-trip when `Some` and emit no key when `None`.

use super::*;

// ---- TrashEntry content-commitment round-trip (#293) -----------------
//
// Primary subject: `trash_entry_to_canonical`'s optional-key discipline (a
// `None` must emit no key at all). Also covers `decode::entries::
// parse_trash_entry` on the read-back leg.

#[test]
fn trash_entry_fingerprint_some_round_trips() {
    // A TrashEntry carrying a content commitment must survive a full
    // encode → decode cycle with the fingerprint intact (#293).
    let mut m = populated_manifest();
    m.trash[0].fingerprint = Some([0x7a; BLOCK_FINGERPRINT_LEN]);
    let bytes = encode_manifest(&m).unwrap();
    let decoded = decode_manifest(bytes.expose()).unwrap();
    assert_eq!(
        decoded.trash[0].fingerprint,
        Some([0x7a; BLOCK_FINGERPRINT_LEN]),
        "Some(fingerprint) must round-trip"
    );
    // The typed key must NOT leak into the forward-compat `unknown` map.
    assert!(
        decoded.trash[0].unknown.is_empty(),
        "fingerprint must decode as a typed field, not into unknown"
    );
}

#[test]
fn trash_entry_fingerprint_none_omits_key() {
    // A legacy-shaped entry (no commitment) must encode WITHOUT the
    // "fingerprint" key and decode back to None — byte-compatible with
    // pre-#293 manifests.
    let mut m = populated_manifest();
    m.trash[0].fingerprint = None;
    let bytes = encode_manifest(&m).unwrap();
    // The "fingerprint" key must be byte-absent from the TrashEntry
    // encoding (legacy-byte-identical — the frozen-v1 no-format-bump
    // guarantee). We encode the trash entry in isolation so the check is
    // scoped to TrashEntry bytes only (BlockEntry.fingerprint is always
    // present and would otherwise be a false positive).
    let entry_bytes = to_canonical_vec(&trash_entry_to_canonical(&m.trash[0])).unwrap();
    assert!(
        !String::from_utf8_lossy(entry_bytes.expose()).contains("fingerprint"),
        "None must not emit the fingerprint key"
    );
    let decoded = decode_manifest(bytes.expose()).unwrap();
    assert_eq!(decoded.trash[0].fingerprint, None, "None must round-trip");
}

// ---- TrashEntry.purged_at_ms round-trip (#399) ------------------------
//
// Same primary subject and same cross-module coverage as the #293 pair
// above.

#[test]
fn trash_entry_purged_at_ms_some_round_trips() {
    // A TrashEntry marked as purged must survive a full encode → decode
    // cycle with purged_at_ms intact (#399).
    let mut m = populated_manifest();
    m.trash[0].purged_at_ms = Some(1_724_000_000_123);
    let bytes = encode_manifest(&m).unwrap();
    let decoded = decode_manifest(bytes.expose()).unwrap();
    assert_eq!(
        decoded.trash[0].purged_at_ms,
        Some(1_724_000_000_123),
        "Some(purged_at_ms) must round-trip"
    );
    // The typed key must NOT leak into the forward-compat `unknown` map.
    assert!(
        decoded.trash[0].unknown.is_empty(),
        "purged_at_ms must decode as a typed field, not into unknown"
    );
}

#[test]
fn trash_entry_purged_at_ms_none_roundtrips_byte_identical() {
    // A still-restorable trash entry (not purged) must encode WITHOUT
    // the "purged_at_ms" key and decode back to None — byte-compatible
    // with pre-#399 manifests (frozen-v1 no-format-bump guarantee).
    let mut m = populated_manifest();
    m.trash[0].purged_at_ms = None;
    let entry_bytes = to_canonical_vec(&trash_entry_to_canonical(&m.trash[0])).unwrap();
    assert!(
        !String::from_utf8_lossy(entry_bytes.expose()).contains("purged_at_ms"),
        "None must not emit the purged_at_ms key"
    );

    let bytes = encode_manifest(&m).unwrap();
    let decoded = decode_manifest(bytes.expose()).unwrap();
    assert_eq!(decoded.trash[0].purged_at_ms, None, "None must round-trip");

    // Absent key, not explicit null: re-encoding the decoded entry
    // reproduces byte-identical bytes to the pre-purge entry.
    let re_entry_bytes = to_canonical_vec(&trash_entry_to_canonical(&decoded.trash[0])).unwrap();
    assert_eq!(
        entry_bytes, re_entry_bytes,
        "None must re-encode byte-identically (no explicit null)"
    );
}
