//! `write_settings` edits the block itself rather than through `save_block`
//! (#1012), so it has to keep the same hidden state and refuse the same
//! unreadable block. Seeded here because the public API cannot mint `unknown`
//! data, later versions or a foreign tombstone with a chosen clock.

use super::*;
use crate::error::FfiVaultError;
use crate::settings::{
    deterministic_uuid_16, write_settings, Settings, SETTINGS_BLOCK_NAME, SETTINGS_RECORD_TYPE,
};
use crate::OpenVaultOutput;

/// [`seed_plaintext`] (a live and a tombstoned login) as the settings block.
fn seed_settings_block(opened: &OpenVaultOutput) -> BlockPlaintext {
    let seed = BlockPlaintext {
        block_uuid: deterministic_uuid_16(SETTINGS_BLOCK_NAME),
        block_name: SETTINGS_BLOCK_NAME.to_string(),
        ..seed_plaintext()
    };
    crate::edit::save_plaintext(
        &opened.identity,
        &opened.manifest,
        seed.clone(),
        ORIG_DEVICE,
        SEED_MS,
    )
    .expect("seed the settings block");
    seed
}

fn write_defaults(opened: &OpenVaultOutput) -> Result<(), FfiVaultError> {
    write_settings(
        &opened.identity,
        &opened.manifest,
        &Settings::default(),
        SAVE_DEVICE,
        SAVE_MS,
    )
}

/// Versions, `unknown` at every level, the live login and the tombstoned one.
#[test]
fn a_settings_write_changes_nothing_but_the_settings_record() {
    let (_tmp, opened) = open_writable_golden_001();
    let seed = seed_settings_block(&opened);

    write_defaults(&opened).expect("write settings");

    let mut after = decrypt_block_plaintext(&opened.identity, &opened.manifest, &seed.block_uuid)
        .expect("decrypt");
    let settings_record = deterministic_uuid_16(SETTINGS_RECORD_TYPE);
    let count = after.records.len();
    after.records.retain(|r| r.record_uuid != settings_record);
    assert_eq!(count, after.records.len() + 1, "one settings record added");
    assert_eq!(after, seed);
}

/// A settings block that cannot be read and verified is refused, not replaced
/// by a fresh one: it can hold a login.
#[test]
fn a_settings_write_over_an_unreadable_block_is_refused() {
    for bytes_on_disk in [None, Some(b"junk".to_vec())] {
        let (tmp, opened) = open_writable_golden_001();
        let seed = seed_settings_block(&opened);
        let path = tmp.path().join("blocks").join(format!(
            "{}.cbor.enc",
            crate::record::orchestration::uuid_hyphenated(&seed.block_uuid)
        ));
        match &bytes_on_disk {
            Some(junk) => std::fs::write(&path, junk).expect("damage the block file"),
            None => std::fs::remove_file(&path).expect("remove the block file"),
        }

        let err = write_defaults(&opened).expect_err("must be refused");
        assert!(
            matches!(err, FfiVaultError::CorruptVault { .. }),
            "expected CorruptVault, got {err:?}"
        );
        assert_eq!(std::fs::read(&path).ok(), bytes_on_disk, "nothing written");
    }
}
