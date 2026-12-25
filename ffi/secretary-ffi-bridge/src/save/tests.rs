//! `save_block` over an EXISTING block: an update must carry forward
//! everything the foreign caller cannot see, exactly as the edit primitives
//! do (#766), including the tombstoned records it was not sent (#768).
//! Constructed via `core` because the bridge input types intentionally
//! cannot mint `unknown` keys or versions above v1.

use std::collections::BTreeMap;

use secretary_core::crypto::secret::SecretString;
use secretary_core::vault::block::{BlockPlaintext, VectorClockEntry};
use secretary_core::vault::conflict::merge_block;
use secretary_core::vault::record::{Record, RecordField, RecordFieldValue, UnknownValue};

use super::{save_block, BlockInput, FieldInput, FieldInputValue, RecordInput};
use crate::record::orchestration::decrypt_block_plaintext;
use crate::test_support::open_writable_golden_001;

const ORIG_DEVICE: [u8; 16] = [0x07; 16];
const SAVE_DEVICE: [u8; 16] = [0x09; 16];
const SEED_MS: u64 = 1_000;
const DEAD_CREATED_MS: u64 = 1_200;
const TOMBSTONED_MS: u64 = 1_500;
const SAVE_MS: u64 = 2_000;
/// Distinct from v1 and from each other, so a swap or a v1 reset is caught.
const LATER_BLOCK_VERSION: u32 = 2;
const LATER_SCHEMA_VERSION: u32 = 3;

const BLOCK: [u8; 16] = [0x61; 16];
const LIVE: [u8; 16] = [0x62; 16];
const DEAD: [u8; 16] = [0x63; 16];
const NEW: [u8; 16] = [0x64; 16];
/// A second tombstone. It sorts before DEAD, so a carry that sorted by
/// uuid would not give the prior order.
const DEAD2: [u8; 16] = [0x60; 16];
/// A restored record: live again, still holding its death clock.
const REVIVED: [u8; 16] = [0x65; 16];
/// A second device that still holds DEAD as a live record.
const PEER_DEVICE: [u8; 16] = [0x0A; 16];
/// When the peer last wrote DEAD: after its creation, before it was
/// deleted here.
const PEER_MS: u64 = 1_300;

/// A single CBOR int (0x01) is a valid canonical-CBOR unknown value.
fn unknown_map(key: &str) -> BTreeMap<String, UnknownValue> {
    let v = UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical cbor unknown");
    BTreeMap::from([(key.to_string(), v)])
}

fn text_field(text: &str, unknown: BTreeMap<String, UnknownValue>) -> RecordField {
    RecordField {
        value: RecordFieldValue::Text(SecretString::from(text)),
        last_mod: SEED_MS,
        device_uuid: ORIG_DEVICE,
        unknown,
    }
}

fn text_input(name: &str, text: &str) -> FieldInput {
    FieldInput {
        name: name.to_string(),
        value: FieldInputValue::Text(SecretString::from(text)),
    }
}

/// A later client's block: versions above v1, `unknown` at all three levels,
/// one live record and one tombstoned record. The tombstone still holds a
/// field value, which is the shape `tombstone_record` writes (it keeps the
/// fields so the record can be restored).
fn seed_plaintext() -> BlockPlaintext {
    let live = Record {
        record_uuid: LIVE,
        record_type: "login".to_string(),
        fields: BTreeMap::from([
            (
                "keep".to_string(),
                text_field("same", unknown_map("x_keep")),
            ),
            (
                "change".to_string(),
                text_field("v0", unknown_map("x_change")),
            ),
        ]),
        tags: vec![],
        created_at_ms: SEED_MS,
        last_mod_ms: SEED_MS,
        tombstone: false,
        tombstoned_at_ms: 0,
        unknown: unknown_map("x_rec"),
    };
    let dead = Record {
        record_uuid: DEAD,
        record_type: "login".to_string(),
        fields: BTreeMap::from([(
            "gone".to_string(),
            RecordField {
                last_mod: DEAD_CREATED_MS,
                ..text_field("undelete-me", unknown_map("x_gone"))
            },
        )]),
        tags: vec![],
        created_at_ms: DEAD_CREATED_MS,
        last_mod_ms: TOMBSTONED_MS,
        tombstone: true,
        tombstoned_at_ms: TOMBSTONED_MS,
        unknown: unknown_map("x_dead"),
    };
    BlockPlaintext {
        block_version: LATER_BLOCK_VERSION,
        block_uuid: BLOCK,
        block_name: "Later".to_string(),
        schema_version: LATER_SCHEMA_VERSION,
        records: vec![live, dead],
        unknown: unknown_map("x_block"),
    }
}

fn record_input(record_uuid: [u8; 16], fields: Vec<FieldInput>) -> RecordInput {
    RecordInput {
        record_uuid,
        record_type: "login".to_string(),
        tags: vec![],
        fields,
    }
}

#[test]
fn an_update_carries_forward_what_the_caller_cannot_see() {
    let (_tmp, opened) = open_writable_golden_001();
    crate::edit::save_plaintext(
        &opened.identity,
        &opened.manifest,
        seed_plaintext(),
        ORIG_DEVICE,
        SEED_MS,
    )
    .expect("seed a later client's block");

    let input = BlockInput {
        block_uuid: BLOCK,
        block_name: "Later".to_string(),
        // Not the seed's order: each record must find its prior copy by
        // `record_uuid`, not by position.
        records: vec![
            record_input(NEW, vec![text_input("fresh", "x")]),
            record_input(DEAD, vec![text_input("back", "again")]),
            record_input(
                LIVE,
                vec![text_input("keep", "same"), text_input("change", "v1")],
            ),
        ],
    };
    save_block(
        &opened.identity,
        &opened.manifest,
        input,
        SAVE_DEVICE,
        SAVE_MS,
    )
    .expect("save_block over the existing block");

    let after =
        decrypt_block_plaintext(&opened.identity, &opened.manifest, &BLOCK).expect("decrypt");
    let rec = |uuid: [u8; 16]| {
        after
            .records
            .iter()
            .find(|r| r.record_uuid == uuid)
            .expect("record present")
    };

    assert_eq!(
        after.records.len(),
        3,
        "a tombstone the caller sent back is rebuilt, not also carried forward"
    );

    // Block level.
    assert_eq!(
        (after.block_version, after.schema_version),
        (LATER_BLOCK_VERSION, LATER_SCHEMA_VERSION),
        "an update must keep the block's versions, not reset them to v1"
    );
    assert!(after.unknown.contains_key("x_block"), "block-level unknown");

    // An existing live record.
    let live = rec(LIVE);
    assert_eq!(
        live.unknown.keys().collect::<Vec<_>>(),
        ["x_rec"],
        "record-level unknown, from this record's own prior copy"
    );
    assert_eq!(live.created_at_ms, SEED_MS, "created_at_ms preserved");
    assert_eq!(live.last_mod_ms, SAVE_MS, "last_mod_ms bumped");
    let keep = &live.fields["keep"];
    assert!(
        keep.unknown.contains_key("x_keep"),
        "unchanged field unknown"
    );
    assert_eq!(
        (keep.last_mod, keep.device_uuid),
        (SEED_MS, ORIG_DEVICE),
        "an unchanged field keeps its clock, so it cannot clobber a concurrent edit"
    );
    let change = &live.fields["change"];
    assert!(
        change.unknown.contains_key("x_change"),
        "changed field unknown"
    );
    assert_eq!(
        (change.last_mod, change.device_uuid),
        (SAVE_MS, SAVE_DEVICE)
    );

    // A tombstoned record the caller resurrects keeps its death clock.
    let dead = rec(DEAD);
    assert!(!dead.tombstone, "saved record is live");
    assert_eq!(
        dead.tombstoned_at_ms, TOMBSTONED_MS,
        "death clock preserved"
    );
    assert_eq!(dead.created_at_ms, DEAD_CREATED_MS);
    assert_eq!(dead.unknown.keys().collect::<Vec<_>>(), ["x_dead"]);

    // A record new to the block starts fresh.
    let new = rec(NEW);
    assert_eq!(new.created_at_ms, SAVE_MS);
    assert!(new.unknown.is_empty());
    assert_eq!(new.fields["fresh"].last_mod, SAVE_MS);
}

/// An update reads the existing block to carry its hidden state forward, so
/// a block it cannot read and verify must be REFUSED, not silently replaced
/// by a v1 copy with every unknown dropped (the #766 downgrade, by another
/// route). The block file is left exactly as it was.
#[test]
fn an_update_over_an_unreadable_block_is_refused() {
    let (tmp, opened) = open_writable_golden_001();
    crate::edit::save_plaintext(
        &opened.identity,
        &opened.manifest,
        seed_plaintext(),
        ORIG_DEVICE,
        SEED_MS,
    )
    .expect("seed a later client's block");
    let path = tmp.path().join("blocks").join(format!(
        "{}.cbor.enc",
        crate::record::orchestration::uuid_hyphenated(&BLOCK)
    ));
    let mut tampered = std::fs::read(&path).expect("read block file");
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    std::fs::write(&path, &tampered).expect("tamper block file");

    let input = BlockInput {
        block_uuid: BLOCK,
        block_name: "Later".to_string(),
        records: vec![record_input(LIVE, vec![text_input("keep", "same")])],
    };
    let err = save_block(
        &opened.identity,
        &opened.manifest,
        input,
        SAVE_DEVICE,
        SAVE_MS,
    )
    .expect_err("an update over an unreadable block must fail");
    assert!(
        matches!(err, crate::error::FfiVaultError::CorruptVault { .. }),
        "expected CorruptVault, got {err:?}"
    );
    assert_eq!(
        std::fs::read(&path).expect("re-read block file"),
        tampered,
        "the unreadable block must not be overwritten"
    );
}

/// A LIVE record the caller leaves out of an update is removed (the
/// documented whole-block semantics). A TOMBSTONED one is carried forward
/// untouched (#768): `read_block(.., include_deleted = false)` never showed
/// it, so leaving it out cannot mean "erase this deletion". Every omitted
/// tombstone is carried, in the prior order and with its field values; a
/// restored record is live, so its leftover death clock does not keep it.
#[test]
fn an_update_removes_an_omitted_live_record_and_keeps_an_omitted_tombstone() {
    let (_tmp, opened) = open_writable_golden_001();
    let mut seed = seed_plaintext();
    let dead = seed.records[1].clone();
    seed.records.push(Record {
        record_uuid: DEAD2,
        ..dead.clone()
    });
    seed.records.push(Record {
        record_uuid: REVIVED,
        tombstone: false,
        last_mod_ms: TOMBSTONED_MS + 1,
        ..dead
    });
    crate::edit::save_plaintext(
        &opened.identity,
        &opened.manifest,
        seed.clone(),
        ORIG_DEVICE,
        SEED_MS,
    )
    .expect("seed a later client's block");

    let input = BlockInput {
        block_uuid: BLOCK,
        block_name: "Later".to_string(),
        records: vec![record_input(NEW, vec![text_input("fresh", "x")])],
    };
    save_block(
        &opened.identity,
        &opened.manifest,
        input,
        SAVE_DEVICE,
        SAVE_MS,
    )
    .expect("save_block over the existing block");

    let after =
        decrypt_block_plaintext(&opened.identity, &opened.manifest, &BLOCK).expect("decrypt");
    let uuids: Vec<[u8; 16]> = after.records.iter().map(|r| r.record_uuid).collect();
    assert_eq!(
        uuids,
        [NEW, DEAD, DEAD2],
        "both omitted live records are removed, both omitted tombstones are kept"
    );
    let seed_dead: Vec<&Record> = seed.records.iter().filter(|r| r.tombstone).collect();
    assert_eq!(
        after.records[1..].iter().collect::<Vec<_>>(),
        seed_dead,
        "a carried tombstone is the prior copy unchanged: fields, death clock, unknown and all"
    );
}

/// A block whose records are all deleted reads back empty, so a caller
/// that only renames it sends no records. The tombstones are still carried.
#[test]
fn an_update_that_sends_no_records_still_carries_the_tombstones() {
    let mut seed = seed_plaintext();
    seed.records.retain(|r| r.tombstone);
    let saved = BlockInput {
        block_uuid: BLOCK,
        block_name: "Renamed".to_string(),
        records: vec![],
    }
    .into_block_plaintext(Some(&seed), SAVE_MS, SAVE_DEVICE);
    assert_eq!(saved.records, seed.records);
}

/// What #768 lost: a peer still holding the deleted record as a live copy
/// brought it back on the next concurrent sync, because core's block merge
/// keeps a record that exists on one side only. With the tombstone carried
/// forward, the merge sees both copies and the deletion wins.
#[test]
fn a_carried_tombstone_keeps_the_record_deleted_against_a_peers_live_copy() {
    let seed = seed_plaintext();
    let saved = BlockInput {
        block_uuid: BLOCK,
        block_name: "Later".to_string(),
        records: vec![record_input(LIVE, vec![text_input("keep", "same")])],
    }
    .into_block_plaintext(Some(&seed), SAVE_MS, SAVE_DEVICE);

    // The peer's copy predates the deletion: DEAD is still live there.
    let mut peer = seed;
    let peer_dead = peer
        .records
        .iter_mut()
        .find(|r| r.record_uuid == DEAD)
        .expect("seed holds DEAD");
    peer_dead.tombstone = false;
    peer_dead.tombstoned_at_ms = 0;
    peer_dead.last_mod_ms = PEER_MS;
    peer_dead.fields.insert(
        "secret".to_string(),
        RecordField {
            value: RecordFieldValue::Text(SecretString::from("old")),
            last_mod: PEER_MS,
            device_uuid: PEER_DEVICE,
            unknown: BTreeMap::new(),
        },
    );

    let clock = |device_uuid| {
        [VectorClockEntry {
            device_uuid,
            counter: 1,
        }]
    };
    // Both merge orders: the deletion must win whichever side is local.
    for (local, local_device, remote, remote_device) in [
        (&saved, SAVE_DEVICE, &peer, PEER_DEVICE),
        (&peer, PEER_DEVICE, &saved, SAVE_DEVICE),
    ] {
        let merged = merge_block(
            local,
            &clock(local_device),
            remote,
            &clock(remote_device),
            SAVE_DEVICE,
        )
        .expect("concurrent merge")
        .merged;
        let dead = merged
            .records
            .iter()
            .find(|r| r.record_uuid == DEAD)
            .expect("DEAD is still in the merged block");
        assert!(dead.tombstone, "the deletion survives the merge");
        assert_eq!(dead.tombstoned_at_ms, TOMBSTONED_MS);
        assert!(dead.fields.is_empty(), "the peer's stale field is dropped");
    }
}

/// A new block has no prior copy, so there is nothing to carry forward.
#[test]
fn an_insert_writes_only_the_records_it_is_sent() {
    let plaintext = BlockInput {
        block_uuid: BLOCK,
        block_name: "New".to_string(),
        records: vec![record_input(NEW, vec![])],
    }
    .into_block_plaintext(None, SAVE_MS, SAVE_DEVICE);
    let uuids: Vec<[u8; 16]> = plaintext.records.iter().map(|r| r.record_uuid).collect();
    assert_eq!(uuids, [NEW]);
}

/// A block the manifest lists but whose file is gone is not an insert: the
/// save must refuse rather than write a fresh v1 block in its place.
#[test]
fn an_update_over_a_missing_block_file_is_refused() {
    let (tmp, opened) = open_writable_golden_001();
    crate::edit::save_plaintext(
        &opened.identity,
        &opened.manifest,
        seed_plaintext(),
        ORIG_DEVICE,
        SEED_MS,
    )
    .expect("seed a later client's block");
    let path = tmp.path().join("blocks").join(format!(
        "{}.cbor.enc",
        crate::record::orchestration::uuid_hyphenated(&BLOCK)
    ));
    std::fs::remove_file(&path).expect("remove block file");

    let input = BlockInput {
        block_uuid: BLOCK,
        block_name: "Later".to_string(),
        records: vec![record_input(LIVE, vec![text_input("keep", "same")])],
    };
    let err = save_block(
        &opened.identity,
        &opened.manifest,
        input,
        SAVE_DEVICE,
        SAVE_MS,
    )
    .expect_err("an update over a missing block file must fail");
    assert!(
        matches!(err, crate::error::FfiVaultError::CorruptVault { .. }),
        "expected CorruptVault, got {err:?}"
    );
    assert!(!path.exists(), "no replacement block may be written");
}
