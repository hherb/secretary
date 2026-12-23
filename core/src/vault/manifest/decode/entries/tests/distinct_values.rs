//! Duplicate-VALUE rejection across distinct array entries, and §4.2's one
//! exception to it (`recipients`). Moved verbatim out of `entries/tests.rs`
//! (#813); see the parent module's doc for why the rejecting bodies are
//! built by surgery.

use super::*;

#[test]
fn rejects_duplicate_device_uuid_in_vector_clock() {
    // Two DISTINCT vector_clock entries, encoded conformantly, then the
    // repeat planted in the bytes: `encode_manifest` refuses to emit one
    // itself (#600), and a fixture only a non-conformant writer could
    // produce is the wrong fixture for a reader test anyway.
    let m = Manifest {
        manifest_version: MANIFEST_VERSION_V1,
        vault_uuid: [0x01; UUID_LEN],
        format_version: FORMAT_VERSION_V1,
        suite_id: SUITE_ID_V1,
        owner_user_uuid: [0x02; UUID_LEN],
        vector_clock: vec![
            VectorClockEntry {
                device_uuid: [0x33; UUID_LEN],
                counter: 1,
            },
            VectorClockEntry {
                device_uuid: [0x34; UUID_LEN],
                counter: 2,
            },
        ],
        blocks: Vec::new(),
        trash: Vec::new(),
        kdf_params: dummy_kdf_params(),
        unknown: BTreeMap::new(),
    };
    let conformant = encode_manifest(&m).expect("the distinct manifest encodes");
    let bytes = copy_entry_field(
        conformant.expose(),
        BodyArray::Top("vector_clock"),
        0,
        1,
        "device_uuid",
    );
    let err = expect_rejected(
        decode_manifest(&bytes),
        "duplicate device_uuid must be rejected on decode",
    );
    assert!(
        matches!(err, ManifestError::VectorClockDuplicateDevice),
        "expected VectorClockDuplicateDevice, got {err:?}"
    );
}

#[test]
fn rejects_duplicate_block_uuid() {
    // Distinct on the wire, repeated by surgery -- see the module doc.
    let make_block = |suffix: u8| BlockEntry {
        block_uuid: [0x76 + suffix; UUID_LEN],
        block_name: format!("blk-{suffix}"),
        fingerprint: [suffix; BLOCK_FINGERPRINT_LEN],
        recipients: vec![[0xc1; UUID_LEN]],
        vector_clock_summary: Vec::new(),
        suite_id: SUITE_ID_V1,
        created_at_ms: 1,
        last_mod_ms: 2,
        unknown: BTreeMap::new(),
    };
    let m = Manifest {
        manifest_version: MANIFEST_VERSION_V1,
        vault_uuid: [0x01; UUID_LEN],
        format_version: FORMAT_VERSION_V1,
        suite_id: SUITE_ID_V1,
        owner_user_uuid: [0x02; UUID_LEN],
        vector_clock: Vec::new(),
        blocks: vec![make_block(1), make_block(2)],
        trash: Vec::new(),
        kdf_params: dummy_kdf_params(),
        unknown: BTreeMap::new(),
    };
    let conformant = encode_manifest(&m).expect("the distinct manifest encodes");
    let bytes = copy_entry_field(
        conformant.expose(),
        BodyArray::Top("blocks"),
        0,
        1,
        "block_uuid",
    );
    let err = expect_rejected(
        decode_manifest(&bytes),
        "duplicate block_uuid must be rejected on decode",
    );
    assert!(
        matches!(err, ManifestError::DuplicateBlockUuid),
        "expected DuplicateBlockUuid, got {err:?}"
    );
}

#[test]
fn rejects_duplicate_trash_uuid() {
    // The manifest carries the most-recent tombstone per block_uuid only
    // (vault-format §7), so two trash entries sharing a block_uuid are
    // nonsensical — a sign of corruption or attack — and rejected on
    // decode, mirroring the `blocks` duplicate rule.
    // Distinct on the wire, repeated by surgery -- see the module doc.
    let make_trash = |suffix: u8| TrashEntry {
        block_uuid: [0x87 + suffix; UUID_LEN],
        tombstoned_at_ms: u64::from(suffix),
        tombstoned_by: [0xd1; UUID_LEN],
        fingerprint: Some([suffix; BLOCK_FINGERPRINT_LEN]),
        purged_at_ms: None,
        unknown: BTreeMap::new(),
    };
    let m = Manifest {
        manifest_version: MANIFEST_VERSION_V1,
        vault_uuid: [0x01; UUID_LEN],
        format_version: FORMAT_VERSION_V1,
        suite_id: SUITE_ID_V1,
        owner_user_uuid: [0x02; UUID_LEN],
        vector_clock: Vec::new(),
        blocks: Vec::new(),
        trash: vec![make_trash(1), make_trash(2)],
        kdf_params: dummy_kdf_params(),
        unknown: BTreeMap::new(),
    };
    let conformant = encode_manifest(&m).expect("the distinct manifest encodes");
    let bytes = copy_entry_field(
        conformant.expose(),
        BodyArray::Top("trash"),
        0,
        1,
        "block_uuid",
    );
    let err = expect_rejected(
        decode_manifest(&bytes),
        "duplicate trash block_uuid must be rejected on decode",
    );
    assert!(
        matches!(err, ManifestError::DuplicateTrashUuid),
        "expected DuplicateTrashUuid, got {err:?}"
    );
}

/// A repeated `contact_uuid` inside one block's `recipients` is ACCEPTED
/// (vault-format §4.2's one exception to the repeated-value rules).
///
/// This is the negative counterpart to the three duplicate-rejection tests
/// above, and until #594 nothing pinned it. That mattered in a specific
/// way: §4.2 now states the exception normatively, and a reader "tidying
/// up" the asymmetry — adding a uniqueness check to `parse_recipients`
/// beside the three it has — would narrow a v1-FROZEN decoder and start
/// rejecting manifests this codebase has always been able to emit. The
/// rule has a reason: a repeated recipient denotes no additional grant, so
/// unlike a repeated `block_uuid` (two entries claiming one block, which
/// two conformant readers could resolve differently) it introduces no
/// ambiguity to resolve.
///
/// `conformance.py`'s section MUQ pins the same acceptance from the
/// clean-room side, via `manifest_uniqueness_kat.json`'s
/// `recipients__duplicate_contact_uuid` row.
#[test]
fn accepts_duplicate_contact_uuid_in_recipients() {
    let dupe_recipient = [0xc1; UUID_LEN];
    let m = Manifest {
        manifest_version: MANIFEST_VERSION_V1,
        vault_uuid: [0x01; UUID_LEN],
        format_version: FORMAT_VERSION_V1,
        suite_id: SUITE_ID_V1,
        owner_user_uuid: [0x02; UUID_LEN],
        vector_clock: Vec::new(),
        blocks: vec![BlockEntry {
            block_uuid: [0x77; UUID_LEN],
            block_name: "blk".to_string(),
            fingerprint: [0x01; BLOCK_FINGERPRINT_LEN],
            recipients: vec![dupe_recipient, dupe_recipient],
            vector_clock_summary: Vec::new(),
            suite_id: SUITE_ID_V1,
            created_at_ms: 1,
            last_mod_ms: 2,
            unknown: BTreeMap::new(),
        }],
        trash: Vec::new(),
        kdf_params: dummy_kdf_params(),
        unknown: BTreeMap::new(),
    };
    let bytes = encode_manifest(&m).expect("encode duplicate recipients");
    // `unexpected` rather than a bare `{:?}` on the Result: a `Manifest`'s
    // own Debug prints every `block_name`, which is user-authored
    // plaintext, and that reaches CI logs on failure (#584 review).
    let outcome = decode_manifest(bytes.expose());
    assert!(
        outcome.is_ok(),
        "duplicate recipients must be ACCEPTED (§4.2's one exception): {}",
        unexpected(&outcome)
    );
    let decoded = outcome.expect("asserted Ok immediately above");
    assert_eq!(
        decoded.blocks[0].recipients,
        vec![dupe_recipient, dupe_recipient],
        "the repeat must round-trip verbatim, not be silently deduplicated"
    );
}
