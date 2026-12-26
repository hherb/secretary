//! Integration tests for the bridge settings orchestrators
//! (`read_settings` / `write_settings`) against a writable copy of
//! `golden_vault_001`. Proves: read of an absent settings block returns
//! defaults; write-then-read round-trips; and a partial update (touching
//! only retention) preserves every other field.

#[allow(dead_code)]
mod share_block_helpers;

use secretary_core::crypto::secret::{SecretBytes, SecretString};
use secretary_ffi_bridge::settings::{read_settings, write_settings, Settings};
use secretary_ffi_bridge::{
    deterministic_uuid_16, purge_block, save_block, trash_block, BlockInput, FieldInput,
    FieldInputValue, RecordInput, SettingsWarning, MS_PER_DAY, REAUTH_WINDOW_DEFAULT_MS,
    SETTINGS_BLOCK_NAME, SETTINGS_FIELD_AUTO_LOCK_TIMEOUT_MS, SETTINGS_RECORD_TYPE,
};

use share_block_helpers::{fresh_writable_vault, DEVICE_UUID, NOW_MS_BASE};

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
/// has a fixed one. A write brings a trashed settings block back, so the uuid
/// the clients hide stays in use. A purged one cannot come back, so the write
/// moves on to the next predictable uuid, the same on every device.
#[test]
fn write_after_the_settings_block_was_trashed_reuses_or_succeeds_it() {
    for purges in [0, 1, 2] {
        let (_tmp, identity, manifest) = fresh_writable_vault();
        let blocks_without_settings = manifest.block_count();
        let write = |timeout_ms, now_ms| {
            let settings = Settings {
                auto_lock_timeout_ms: timeout_ms,
                ..Settings::default()
            };
            write_settings(&identity, &manifest, &settings, DEVICE_UUID, now_ms)
        };
        let mut now_ms = NOW_MS_BASE;
        for purged_so_far in 0..purges {
            let uuid = settings_block_uuid(purged_so_far);
            write(700_000, now_ms).expect("write before purge");
            trash_block(&identity, &manifest, uuid, DEVICE_UUID, now_ms + 1).expect("trash");
            purge_block(&identity, &manifest, uuid, DEVICE_UUID, now_ms + 2).expect("purge");
            now_ms += 3;
        }
        let uuid = settings_block_uuid(purges);
        write(700_000, now_ms).expect("write before trash");
        trash_block(&identity, &manifest, uuid, DEVICE_UUID, now_ms + 1).expect("trash");

        for (timeout_ms, now_ms) in [(800_000, now_ms + 2), (900_000, now_ms + 3)] {
            write(timeout_ms, now_ms).expect("write after trash");
            let (got, warnings) = read_settings(&identity, &manifest).expect("read");
            assert_eq!(got.auto_lock_timeout_ms, timeout_ms);
            assert!(warnings.is_empty());
        }
        assert_eq!(manifest.block_count(), blocks_without_settings + 1);
        assert!(manifest.find_block(&uuid).is_some(), "{purges} purges");
    }
}

/// The settings block's uuid after `purged` earlier ones were purged. Frozen:
/// two devices that both write after a purge must land on one block.
fn settings_block_uuid(purged: u32) -> [u8; 16] {
    match purged {
        0 => deterministic_uuid_16(SETTINGS_BLOCK_NAME),
        n => deterministic_uuid_16(&format!("{SETTINGS_BLOCK_NAME}/{n}")),
    }
}
