//! `append_record` and `move_record` never put a second record with one
//! `record_uuid` into a block (#1016).

use secretary_core::vault::block::BlockPlaintext;

use crate::error::{detail, FfiVaultError};

/// Refuse `record_uuid` if `block` already holds it, live or tombstoned.
///
/// A merge indexes a block's records by uuid and keeps only the later of two
/// copies, so the other record's content is lost. A record moved back beside
/// its own tombstone also keeps its old field clocks, so a merge with a peer's
/// copy of that tombstone drops its fields. This checks only the uuid being
/// inserted: a block that already holds some other repeat stays editable.
pub(super) fn ensure_record_uuid_unused(
    block: &BlockPlaintext,
    record_uuid: &[u8; 16],
) -> Result<(), FfiVaultError> {
    if block.records.iter().any(|r| r.record_uuid == *record_uuid) {
        return Err(FfiVaultError::RecordUuidAlreadyInBlock {
            uuid_hex: detail::uuid_hex(record_uuid),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rand_core::{OsRng, RngCore};
    use secretary_core::crypto::secret::SecretString;

    use crate::edit::{
        append_record, create_block, move_record, save_plaintext, tombstone_record, RecordContent,
    };
    use crate::error::FfiVaultError;
    use crate::record::orchestration::decrypt_block_plaintext;
    use crate::save::input::{FieldInput, FieldInputValue};
    use crate::test_support::open_writable_golden_001;
    use crate::OpenVaultOutput;

    const DEVICE_UUID: [u8; 16] = [0x07; 16];

    fn random_uuid() -> [u8; 16] {
        let mut uuid = [0u8; 16];
        OsRng.fill_bytes(&mut uuid);
        uuid
    }

    fn content(value: &str) -> RecordContent {
        RecordContent {
            record_type: "login".to_string(),
            tags: Vec::new(),
            fields: vec![FieldInput {
                name: "user".to_string(),
                value: FieldInputValue::Text(SecretString::from(value)),
            }],
        }
    }

    /// A new empty block.
    fn new_block(vault: &OpenVaultOutput, now_ms: u64) -> [u8; 16] {
        let block = random_uuid();
        create_block(
            &vault.identity,
            &vault.manifest,
            block,
            "Logins".to_string(),
            DEVICE_UUID,
            now_ms,
        )
        .expect("create block");
        block
    }

    fn append(
        vault: &OpenVaultOutput,
        block: [u8; 16],
        record: [u8; 16],
        now_ms: u64,
    ) -> Result<(), FfiVaultError> {
        append_record(
            &vault.identity,
            &vault.manifest,
            block,
            record,
            content("alice"),
            DEVICE_UUID,
            now_ms,
        )
    }

    fn tombstone(vault: &OpenVaultOutput, block: [u8; 16], record: [u8; 16], now_ms: u64) {
        tombstone_record(
            &vault.identity,
            &vault.manifest,
            block,
            record,
            DEVICE_UUID,
            now_ms,
        )
        .expect("tombstone");
    }

    /// Runs `write`, requiring `RecordUuidAlreadyInBlock` for `record` and
    /// an unchanged vault folder: every block write re-signs the manifest,
    /// so its bytes stand for all of them.
    fn assert_refused(
        folder: &std::path::Path,
        record: [u8; 16],
        write: impl FnOnce() -> Result<(), FfiVaultError>,
    ) {
        let read_all = || {
            let mut files: BTreeMap<_, _> = std::fs::read_dir(folder.join("blocks"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .map(|p| (p.clone(), std::fs::read(p).unwrap()))
                .collect();
            let manifest = folder.join("manifest.cbor.enc");
            files.insert(manifest.clone(), std::fs::read(manifest).unwrap());
            files
        };
        let before = read_all();
        match write() {
            Err(FfiVaultError::RecordUuidAlreadyInBlock { uuid_hex }) => {
                assert_eq!(uuid_hex.as_str(), hex::encode(record));
            }
            other => panic!("expected RecordUuidAlreadyInBlock, got {other:?}"),
        }
        assert!(read_all() == before, "a refused write must not touch disk");
    }

    /// The taken uuid is neither the first record nor the last.
    #[test]
    fn append_over_a_live_record_uuid_is_refused() {
        let (tmp, vault) = open_writable_golden_001();
        let (block, record) = (new_block(&vault, 1), random_uuid());
        for uuid in [random_uuid(), record, random_uuid()] {
            append(&vault, block, uuid, 2).expect("first append");
        }
        assert_refused(tmp.path(), record, || append(&vault, block, record, 3));
    }

    #[test]
    fn append_over_a_tombstoned_record_uuid_is_refused() {
        let (tmp, vault) = open_writable_golden_001();
        let (block, record) = (new_block(&vault, 1), random_uuid());
        append(&vault, block, record, 2).expect("first append");
        tombstone(&vault, block, record, 3);
        assert_refused(tmp.path(), record, || append(&vault, block, record, 4));
    }

    #[test]
    fn move_onto_a_live_record_uuid_is_refused_and_keeps_the_source() {
        let (tmp, vault) = open_writable_golden_001();
        let (source, target) = (new_block(&vault, 1), new_block(&vault, 2));
        let (moving, taken) = (random_uuid(), random_uuid());
        append(&vault, source, moving, 3).expect("seed source");
        append(&vault, target, taken, 4).expect("seed target");

        assert_refused(tmp.path(), taken, || {
            move_record(
                &vault.identity,
                &vault.manifest,
                source,
                target,
                moving,
                taken,
                DEVICE_UUID,
                5,
            )
        });

        let kept = decrypt_block_plaintext(&vault.identity, &vault.manifest, &source).unwrap();
        assert!(!kept.records[0].tombstone, "the source must stay live");
    }

    /// Moving a record away and back under its own uuid meets the tombstone
    /// the first move left behind.
    #[test]
    fn move_back_onto_the_tombstone_left_behind_is_refused() {
        let (tmp, vault) = open_writable_golden_001();
        let (home, away) = (new_block(&vault, 1), new_block(&vault, 2));
        let record = random_uuid();
        append(&vault, home, record, 3).expect("seed");
        let relocate = |from, to, now_ms| {
            move_record(
                &vault.identity,
                &vault.manifest,
                from,
                to,
                record,
                record,
                DEVICE_UUID,
                now_ms,
            )
        };
        relocate(home, away, 4).expect("move away");
        assert_refused(tmp.path(), record, || relocate(away, home, 5));

        let kept = decrypt_block_plaintext(&vault.identity, &vault.manifest, &away).unwrap();
        assert!(!kept.records[0].tombstone, "the source must stay live");
    }

    /// A block written before the refusal can already hold a repeat. Only
    /// the uuid being inserted matters, so such a block still takes others.
    #[test]
    fn a_block_already_holding_a_repeat_still_accepts_a_fresh_uuid() {
        let (_tmp, vault) = open_writable_golden_001();
        let (block, record) = (new_block(&vault, 1), random_uuid());
        append(&vault, block, record, 2).expect("first append");
        let mut plaintext =
            decrypt_block_plaintext(&vault.identity, &vault.manifest, &block).unwrap();
        plaintext.records.push(plaintext.records[0].clone());
        save_plaintext(&vault.identity, &vault.manifest, plaintext, DEVICE_UUID, 3).unwrap();

        append(&vault, block, random_uuid(), 4).expect("a fresh uuid is accepted");
    }
}
