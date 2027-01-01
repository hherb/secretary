//! A whole-block update that leaves out a record the block holds live is
//! refused (#1012). It used to remove the record without a tombstone, so a
//! device that still held it brought it back at the next concurrent sync.

use super::*;
use crate::error::FfiVaultError;
use crate::test_support::block_and_manifest_files;

/// A restored record: live again, still holding its death clock.
const REVIVED: [u8; 16] = [0x65; 16];

/// [`seed_plaintext`] (LIVE, then the tombstoned DEAD) followed by REVIVED.
fn seed_with_a_restored_record() -> BlockPlaintext {
    let mut seed = seed_plaintext();
    let dead = seed.records[1].clone();
    seed.records.push(Record {
        record_uuid: REVIVED,
        tombstone: false,
        last_mod_ms: TOMBSTONED_MS + 1,
        ..dead
    });
    seed
}

/// A save over [`BLOCK`] that sends `uuids`, each with one field.
fn input_sending(uuids: &[[u8; 16]]) -> BlockInput {
    BlockInput {
        block_uuid: BLOCK,
        block_name: "Later".to_string(),
        records: uuids
            .iter()
            .map(|uuid| record_input(*uuid, vec![text_input("keep", "same")]))
            .collect(),
    }
}

/// Every live record counts, wherever it sits in the block, and the error
/// names the first one left out. The tombstoned DEAD is never the reason.
#[test]
fn an_update_that_leaves_out_a_live_record_is_refused_and_writes_nothing() {
    let (tmp, opened) = open_writable_golden_001();
    crate::edit::save_plaintext(
        &opened.identity,
        &opened.manifest,
        seed_with_a_restored_record(),
        ORIG_DEVICE,
        SEED_MS,
    )
    .expect("seed the block");
    let before = block_and_manifest_files(tmp.path());

    for (sent, omitted) in [
        (vec![LIVE], REVIVED),
        (vec![REVIVED], LIVE),
        (vec![REVIVED, NEW, DEAD], LIVE),
        (vec![], LIVE),
    ] {
        let result = save_block(
            &opened.identity,
            &opened.manifest,
            input_sending(&sent),
            SAVE_DEVICE,
            SAVE_MS,
        );
        match result {
            Err(FfiVaultError::LiveRecordOmitted { uuid_hex }) => {
                assert_eq!(uuid_hex.as_str(), hex::encode(omitted));
            }
            other => panic!("expected LiveRecordOmitted, got {other:?}"),
        }
        assert!(
            block_and_manifest_files(tmp.path()) == before,
            "a refused save must not touch disk"
        );
    }

    // The refusals left the session usable.
    save_block(
        &opened.identity,
        &opened.manifest,
        input_sending(&[REVIVED, LIVE]),
        SAVE_DEVICE,
        SAVE_MS,
    )
    .expect("an update that sends every live record is accepted");
}

/// Two copies of one record (#770, from an older client) read back as two, and
/// the wrappers refuse to send both. Sending one is not leaving it out.
#[test]
fn a_block_holding_a_repeat_can_be_saved_with_one_of_the_copies() {
    let (_tmp, opened) = open_writable_golden_001();
    let mut seed = seed_plaintext();
    seed.records.push(seed.records[0].clone());
    crate::edit::save_plaintext(
        &opened.identity,
        &opened.manifest,
        seed,
        ORIG_DEVICE,
        SEED_MS,
    )
    .expect("seed the block");

    save_block(
        &opened.identity,
        &opened.manifest,
        input_sending(&[LIVE]),
        SAVE_DEVICE,
        SAVE_MS,
    )
    .expect("one copy stands for both");
    let after =
        decrypt_block_plaintext(&opened.identity, &opened.manifest, &BLOCK).expect("decrypt");
    let uuids: Vec<[u8; 16]> = after.records.iter().map(|r| r.record_uuid).collect();
    assert_eq!(uuids, [LIVE, DEAD]);
}
