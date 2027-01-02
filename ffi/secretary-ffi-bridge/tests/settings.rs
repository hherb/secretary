//! Integration tests for the bridge settings orchestrators
//! (`read_settings` / `write_settings`) against a writable copy of
//! `golden_vault_001`. Proves: read of an absent settings block returns
//! defaults; write-then-read round-trips; and a partial update (touching
//! only retention) preserves every other field.

#[allow(dead_code)]
mod share_block_helpers;

use std::fs;

use rand_core::{OsRng, RngCore};
use secretary_core::crypto::secret::{SecretBytes, SecretString};
use secretary_core::vault::format_uuid_hyphenated;
use secretary_ffi_bridge::settings::{read_settings, write_settings, Settings};
use secretary_ffi_bridge::{
    create_block, deterministic_uuid_16, purge_block, read_block, rename_block, restore_block,
    save_block, share_block_to, trash_block, BlockInput, FfiVaultError, FieldInput,
    FieldInputValue, OpenVaultManifest, RecordInput, SettingsWarning, UnlockedIdentity, MS_PER_DAY,
    REAUTH_WINDOW_DEFAULT_MS, SETTINGS_BLOCK_NAME, SETTINGS_FIELD_AUTO_LOCK_TIMEOUT_MS,
    SETTINGS_RECORD_TYPE,
};

use share_block_helpers::{
    fresh_writable_vault, mint_external_card_from_seed32, place_card, DEVICE_UUID, NEW_BLOCK_UUID,
    NOW_MS_BASE,
};

#[test]
fn read_absent_settings_block_returns_defaults() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let (settings, warnings) = read_settings(&identity, &manifest).expect("read");
    assert_eq!(settings, Settings::default());
    assert!(warnings.is_empty());
}

#[test]
fn write_then_read_round_trips() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let want = Settings {
        auto_lock_timeout_ms: 900_000,
        require_password_before_edits: false,
        reauth_grace_window_ms: 30_000,
        retention_window_ms: 45 * MS_PER_DAY,
    };
    write_settings(&identity, &manifest, &want, DEVICE_UUID, NOW_MS_BASE).expect("write");
    let (got, warnings) = read_settings(&identity, &manifest).expect("read");
    assert_eq!(got, want);
    assert!(warnings.is_empty());
}

#[test]
fn partial_update_preserves_other_fields() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    // Seed all 4 fields at non-default values (as desktop would).
    let seeded = Settings {
        auto_lock_timeout_ms: 900_000,
        require_password_before_edits: false,
        reauth_grace_window_ms: 42_000,
        retention_window_ms: 30 * MS_PER_DAY,
    };
    write_settings(&identity, &manifest, &seeded, DEVICE_UUID, NOW_MS_BASE).expect("seed");

    // Mobile-style read → mutate ONLY retention → write.
    let (mut s, _) = read_settings(&identity, &manifest).expect("read");
    s.retention_window_ms = 90 * MS_PER_DAY;
    write_settings(&identity, &manifest, &s, DEVICE_UUID, NOW_MS_BASE + 1).expect("write");

    let (got, _) = read_settings(&identity, &manifest).expect("read");
    assert_eq!(
        got.retention_window_ms,
        90 * MS_PER_DAY,
        "retention updated"
    );
    assert_eq!(got.auto_lock_timeout_ms, 900_000, "auto-lock preserved");
    assert!(
        !got.require_password_before_edits,
        "require-password preserved"
    );
    assert_eq!(got.reauth_grace_window_ms, 42_000, "reauth grace preserved");
    // Sanity: the default is 120_000, so a preserved 42_000 proves it wasn't reset.
    assert_ne!(got.reauth_grace_window_ms, REAUTH_WINDOW_DEFAULT_MS);
}

/// #766: a write clocks only the setting it changes. A newer clock on the
/// others would undo another device's concurrent change of them.
#[test]
fn a_write_keeps_the_clock_of_every_setting_it_does_not_change() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let mut settings = Settings::default();
    write_settings(&identity, &manifest, &settings, DEVICE_UUID, NOW_MS_BASE).expect("seed");
    settings.auto_lock_timeout_ms += 1_000;
    let later = NOW_MS_BASE + 1;
    write_settings(&identity, &manifest, &settings, DEVICE_UUID, later).expect("write");

    let block_uuid = deterministic_uuid_16(SETTINGS_BLOCK_NAME);
    let block = read_block(&identity, &manifest, &block_uuid, false).expect("read block");
    let record = block.record_at(0).expect("the settings record");
    assert_eq!(record.created_at_ms(), NOW_MS_BASE);
    assert_eq!(record.last_mod_ms(), later);
    for field in (0..record.field_count()).filter_map(|i| record.field_at(i)) {
        let changed = field.name() == SETTINGS_FIELD_AUTO_LOCK_TIMEOUT_MS;
        let expected = if changed { later } else { NOW_MS_BASE };
        assert_eq!(field.last_mod_ms(), expected, "{}", field.name());
    }
}

/// Plant a settings block whose sole record carries an unrecognized
/// `record_type` (simulating a future schema version this build doesn't
/// know), via the low-level `save_block` (NOT `write_settings`, which
/// always writes a valid v1 record). `read_settings` must not error: the
/// bridge's `read_settings` is deliberately lenient so a broken/unknown
/// settings record never blocks vault access — it falls back to
/// `Settings::default()` plus a `SettingsWarning::Corrupt`.
#[test]
fn read_unknown_version_record_falls_back_to_defaults_with_warning() {
    let (_tmp, identity, manifest) = fresh_writable_vault();

    let block_uuid = deterministic_uuid_16(SETTINGS_BLOCK_NAME);
    let record_uuid = deterministic_uuid_16("secretary.settings.v99");
    let input = BlockInput {
        block_uuid,
        block_name: SETTINGS_BLOCK_NAME.to_string(),
        records: vec![RecordInput {
            record_uuid,
            record_type: "secretary.settings.v99".to_string(),
            tags: Vec::new(),
            fields: vec![FieldInput {
                name: SETTINGS_FIELD_AUTO_LOCK_TIMEOUT_MS.to_string(),
                value: FieldInputValue::Text(SecretString::from("600000")),
            }],
        }],
    };
    save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).expect("save_block");

    let (settings, warnings) = read_settings(&identity, &manifest).expect("read");
    assert_eq!(settings, Settings::default());
    assert!(!warnings.is_empty());
    assert!(
        warnings
            .iter()
            .any(|w| matches!(w, SettingsWarning::Corrupt { .. })),
        "expected a Corrupt warning, got {warnings:?}"
    );
    let SettingsWarning::Corrupt { detail } = warnings
        .iter()
        .find(|w| matches!(w, SettingsWarning::Corrupt { .. }))
        .expect("Corrupt warning present (checked above)")
    else {
        unreachable!("filtered to Corrupt above");
    };
    // The block's only record is read although its uuid is not ours, so the
    // warning is about that record and not about a missing one.
    assert!(
        detail.as_str().starts_with("settings record unparseable"),
        "{detail}"
    );
    assert!(
        !detail.as_str().contains("secretary.settings.v99"),
        "decrypted record_type leaked into warning detail: {detail}"
    );
}

/// #481/#480 mutation-proof: plant a settings block whose sole field is
/// NOT text-typed (a `Bytes` field), via the low-level `save_block`. This
/// exercises `read_settings`'s own "not text-typed" shape-warning site
/// (`settings/orchestration.rs`), which cannot be reached without a real
/// vault (`read_block`) and so has no vault-free unit-test home. The
/// field's decrypted name must never be echoed into the warning detail —
/// only an ordinal hint may cross.
#[test]
fn read_non_text_field_warning_never_echoes_the_field_name() {
    let (_tmp, identity, manifest) = fresh_writable_vault();

    let block_uuid = deterministic_uuid_16(SETTINGS_BLOCK_NAME);
    let record_uuid = deterministic_uuid_16(SETTINGS_RECORD_TYPE);
    let input = BlockInput {
        block_uuid,
        block_name: SETTINGS_BLOCK_NAME.to_string(),
        records: vec![RecordInput {
            record_uuid,
            record_type: SETTINGS_RECORD_TYPE.to_string(),
            tags: Vec::new(),
            fields: vec![FieldInput {
                name: "secret_field_name_xyz".to_string(),
                value: FieldInputValue::Bytes(SecretBytes::from(vec![0xDE, 0xAD, 0xBE, 0xEF])),
            }],
        }],
    };
    save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).expect("save_block");

    let (settings, warnings) = read_settings(&identity, &manifest).expect("read");
    assert_eq!(settings, Settings::default());
    assert_eq!(warnings.len(), 1);
    match &warnings[0] {
        SettingsWarning::Corrupt { detail } => {
            assert!(
                !detail.as_str().contains("secret_field_name_xyz"),
                "decrypted field name leaked into shape-warning detail: {detail}"
            );
        }
        other => panic!("expected Corrupt, got {other:?}"),
    }
}

/// Plant a valid-v1-record_type settings block whose numeric field text is
/// not an integer, via the low-level `save_block`. `read_settings` must not
/// error: it falls back to `Settings::default()` plus a
/// `SettingsWarning::Corrupt` rather than blocking vault access.
#[test]
fn read_non_integer_field_falls_back_to_defaults_with_warning() {
    let (_tmp, identity, manifest) = fresh_writable_vault();

    let block_uuid = deterministic_uuid_16(SETTINGS_BLOCK_NAME);
    let record_uuid = deterministic_uuid_16(SETTINGS_RECORD_TYPE);
    let input = BlockInput {
        block_uuid,
        block_name: SETTINGS_BLOCK_NAME.to_string(),
        records: vec![RecordInput {
            record_uuid,
            record_type: SETTINGS_RECORD_TYPE.to_string(),
            tags: Vec::new(),
            fields: vec![FieldInput {
                name: SETTINGS_FIELD_AUTO_LOCK_TIMEOUT_MS.to_string(),
                value: FieldInputValue::Text(SecretString::from("not-a-number")),
            }],
        }],
    };
    save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).expect("save_block");

    let (settings, warnings) = read_settings(&identity, &manifest).expect("read");
    assert_eq!(settings, Settings::default());
    assert!(!warnings.is_empty());
    assert!(
        warnings
            .iter()
            .any(|w| matches!(w, SettingsWarning::Corrupt { .. })),
        "expected a Corrupt warning, got {warnings:?}"
    );
}

/// #771: no block can be inserted under a trashed uuid, and the settings block
/// has a fixed one. A write brings a trashed settings block back, so the same
/// uuid stays in use. A purged one cannot come back, so the write moves on to
/// the next predictable uuid, the same on every device.
#[test]
fn write_after_the_settings_block_was_trashed_reuses_or_succeeds_it() {
    for purges in [0, 1, 2] {
        let (_tmp, identity, manifest) = fresh_writable_vault();
        // Another purged block, which must not count as a settings block.
        purge_an_unrelated_block(&identity, &manifest);
        let blocks_without_settings = manifest.block_count();
        let mut now_ms = NOW_MS_BASE + 10;
        for purged_so_far in 0..purges {
            let uuid = settings_block_uuid(purged_so_far);
            write_timeout(&identity, &manifest, 700_000, now_ms).expect("write before purge");
            trash_block(&identity, &manifest, uuid, DEVICE_UUID, now_ms + 1).expect("trash");
            purge_block(&identity, &manifest, uuid, DEVICE_UUID, now_ms + 2).expect("purge");
            now_ms += 3;
        }
        let uuid = settings_block_uuid(purges);
        write_timeout(&identity, &manifest, 700_000, now_ms).expect("write before trash");
        trash_block(&identity, &manifest, uuid, DEVICE_UUID, now_ms + 1).expect("trash");

        assert_writes_land_on(&identity, &manifest, uuid, now_ms + 2);
        assert_eq!(manifest.block_count(), blocks_without_settings + 1);
    }
}

/// A trashed settings block that cannot be restored must not block settings
/// for good: the write moves on as if the block had been purged.
#[test]
fn write_succeeds_a_trashed_settings_block_that_cannot_be_restored() {
    for fault in ["file missing", "file corrupt", "recipient card deleted"] {
        let (tmp, identity, manifest) = fresh_writable_vault();
        let uuid = settings_block_uuid(0);
        write_timeout(&identity, &manifest, 700_000, NOW_MS_BASE).expect("first write");

        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let (_bundle, card) = mint_external_card_from_seed32(seed, "Recipient");
        let recipient = place_card(tmp.path(), &card);
        let at = NOW_MS_BASE + 1;
        share_block_to(&identity, &manifest, uuid, recipient, DEVICE_UUID, at).expect("share");
        trash_block(&identity, &manifest, uuid, DEVICE_UUID, NOW_MS_BASE + 2).expect("trash");

        let name = format_uuid_hyphenated(&uuid);
        let trash_file = tmp
            .path()
            .join(format!("trash/{name}.cbor.enc.{}", NOW_MS_BASE + 2));
        match fault {
            "file missing" => fs::remove_file(trash_file).unwrap(),
            "file corrupt" => {
                assert!(trash_file.exists());
                fs::write(trash_file, b"junk").unwrap();
            }
            _ => {
                let card = format!("contacts/{}.card", format_uuid_hyphenated(&recipient));
                fs::remove_file(tmp.path().join(card)).unwrap();
            }
        }

        assert_writes_land_on(
            &identity,
            &manifest,
            settings_block_uuid(1),
            NOW_MS_BASE + 3,
        );
        assert!(manifest.find_block(&uuid).is_none(), "{fault}");
    }
}

/// Only a fault in the trashed block itself is worked around. An I/O error can
/// pass, so it is reported rather than starting a second settings block.
#[test]
fn write_over_a_trashed_settings_block_reports_an_io_error() {
    let (tmp, identity, manifest) = fresh_writable_vault();
    let uuid = settings_block_uuid(0);
    write_timeout(&identity, &manifest, 700_000, NOW_MS_BASE).expect("first write");
    trash_block(&identity, &manifest, uuid, DEVICE_UUID, NOW_MS_BASE + 1).expect("trash");
    // A file in the folder's place: only the restore reads `trash/`.
    let trash_dir = tmp.path().join("trash");
    fs::remove_dir_all(&trash_dir).unwrap();
    fs::write(&trash_dir, b"").unwrap();

    match write_timeout(&identity, &manifest, 800_000, NOW_MS_BASE + 2) {
        Err(FfiVaultError::FolderInvalid { .. }) => {}
        other => panic!("expected FolderInvalid, got {other:?}"),
    }
    assert!(manifest.find_block(&settings_block_uuid(1)).is_none());
}

/// #1019: a settings block is recognised by its uuid alone. Not by its name,
/// which a user block may carry, and not by what the trash holds: once the
/// first block is restored, nothing there points at its successor any more.
#[test]
fn a_settings_block_is_recognised_by_uuid_alone() {
    let (tmp, identity, manifest) = fresh_writable_vault();
    let (first, successor) = (settings_block_uuid(0), settings_block_uuid(1));
    write_timeout(&identity, &manifest, 700_000, NOW_MS_BASE).expect("first write");
    trash_block(&identity, &manifest, first, DEVICE_UUID, NOW_MS_BASE + 1).expect("trash");
    // Hide the trash file, so the write moves on; then bring it back.
    let (trash_dir, aside) = (tmp.path().join("trash"), tmp.path().join("aside"));
    fs::rename(&trash_dir, &aside).unwrap();
    write_timeout(&identity, &manifest, 800_000, NOW_MS_BASE + 2).expect("write a successor");
    assert_eq!(app_settings_blocks(&manifest), [successor]);
    fs::remove_dir_all(&trash_dir).ok();
    fs::rename(&aside, &trash_dir).unwrap();
    restore_block(&identity, &manifest, first, DEVICE_UUID, NOW_MS_BASE + 3).expect("restore");
    assert_eq!(app_settings_blocks(&manifest), [first, successor]);

    let name = "Renamed by an older client".to_string();
    rename_block(
        &identity,
        &manifest,
        successor,
        name,
        DEVICE_UUID,
        NOW_MS_BASE + 4,
    )
    .unwrap();
    let lookalike = SETTINGS_BLOCK_NAME.to_string();
    create_block(
        &identity,
        &manifest,
        NEW_BLOCK_UUID,
        lookalike,
        DEVICE_UUID,
        NOW_MS_BASE + 5,
    )
    .expect("create a user block with the reserved name");
    assert_eq!(app_settings_blocks(&manifest), [first, successor]);
}

fn write_timeout(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    auto_lock_timeout_ms: u64,
    now_ms: u64,
) -> Result<(), FfiVaultError> {
    let settings = Settings {
        auto_lock_timeout_ms,
        ..Settings::default()
    };
    write_settings(identity, manifest, &settings, DEVICE_UUID, now_ms)
}

/// Two writes in a row both land on the block `uuid` and read back.
fn assert_writes_land_on(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    uuid: [u8; 16],
    now_ms: u64,
) {
    for (timeout_ms, now_ms) in [(800_000, now_ms), (900_000, now_ms + 1)] {
        write_timeout(identity, manifest, timeout_ms, now_ms).expect("write after trash");
        let (got, warnings) = read_settings(identity, manifest).expect("read");
        assert_eq!(got.auto_lock_timeout_ms, timeout_ms);
        assert!(warnings.is_empty());
        assert_eq!(app_settings_blocks(manifest), [uuid]);
    }
}

/// The blocks the clients keep out of the user's block list, by ascending uuid.
fn app_settings_blocks(manifest: &OpenVaultManifest) -> Vec<[u8; 16]> {
    let mut uuids: Vec<_> = manifest
        .block_summaries()
        .into_iter()
        .filter(|b| b.is_app_settings_block)
        .map(|b| b.block_uuid)
        .collect();
    uuids.sort_unstable();
    uuids
}

fn purge_an_unrelated_block(identity: &UnlockedIdentity, manifest: &OpenVaultManifest) {
    let (uuid, at) = (NEW_BLOCK_UUID, NOW_MS_BASE);
    create_block(identity, manifest, uuid, "Other".into(), DEVICE_UUID, at).expect("create");
    trash_block(identity, manifest, uuid, DEVICE_UUID, at + 1).expect("trash");
    purge_block(identity, manifest, uuid, DEVICE_UUID, at + 2).expect("purge");
}

/// The settings block's uuid after `skipped` earlier ones could not be reused.
/// Frozen literals, not a call into the derivation: a change makes two client
/// versions keep two settings blocks.
fn settings_block_uuid(skipped: usize) -> [u8; 16] {
    let hex = [
        "04fcc7aa05345f631e7f1ce2db78ba9a",
        "794ec57878e723a43171238e07a7fafd",
        "a7957a821fd1920957e486554b590a20",
    ][skipped];
    hex::decode(hex).unwrap().try_into().unwrap()
}
