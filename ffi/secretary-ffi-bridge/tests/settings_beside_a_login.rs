//! `read_settings` / `write_settings` on a settings block that holds another
//! record beside the settings (#1012). Builds that listed the settings block
//! as a user block let a login be moved into it.

#[allow(dead_code)]
mod share_block_helpers;

use rand_core::{OsRng, RngCore};
use secretary_core::crypto::secret::SecretString;
use secretary_ffi_bridge::settings::{read_settings, write_settings, Settings};
use secretary_ffi_bridge::{
    append_record, create_block, deterministic_uuid_16, read_block, rename_block, tombstone_record,
    FieldInput, FieldInputValue, OpenVaultManifest, RecordContent, SettingsWarning,
    UnlockedIdentity, SETTINGS_BLOCK_NAME, SETTINGS_RECORD_TYPE,
};

use share_block_helpers::{fresh_writable_vault, DEVICE_UUID, NOW_MS_BASE};

/// #1012: a login that an older client moved into the settings block is not
/// dropped by a settings write, nor re-clocked by it (a newer clock could beat
/// another device's deletion of the login), and does not hide the settings.
#[test]
fn a_login_in_the_settings_block_survives_writes_and_does_not_hide_the_settings() {
    for login_first in [false, true] {
        let (_tmp, identity, manifest) = fresh_writable_vault();
        let block = deterministic_uuid_16(SETTINGS_BLOCK_NAME);
        let login = random_uuid();
        if login_first {
            let name = SETTINGS_BLOCK_NAME.to_string();
            create_block(&identity, &manifest, block, name, DEVICE_UUID, NOW_MS_BASE).unwrap();
            append_login(&identity, &manifest, block, login, NOW_MS_BASE + 1);
            write_timeout(&identity, &manifest, 700_000, NOW_MS_BASE + 2);
        } else {
            write_timeout(&identity, &manifest, 700_000, NOW_MS_BASE);
            append_login(&identity, &manifest, block, login, NOW_MS_BASE + 1);
        }
        assert_timeout_reads_back(&identity, &manifest, 700_000);
        let before = live_record(&identity, &manifest, block, login);

        for (timeout_ms, now_ms) in [(800_000, NOW_MS_BASE + 3), (900_000, NOW_MS_BASE + 4)] {
            write_timeout(&identity, &manifest, timeout_ms, now_ms);
            assert_timeout_reads_back(&identity, &manifest, timeout_ms);
            assert_eq!(
                live_record(&identity, &manifest, block, login),
                before,
                "the login is carried as it was, clocks included"
            );
            let records = read_block(&identity, &manifest, &block, true).expect("read block");
            assert_eq!(records.record_count(), 2, "one settings record, one login");
        }
    }
}

/// A settings record another client deleted is brought back by the next write,
/// beside a record that is not ours. The deleting client's clock is ahead, so
/// the write is stamped one past the deletion, or a merge would undo it (#769).
#[test]
fn a_write_restores_a_deleted_settings_record_beside_a_login() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let (block, login) = (deterministic_uuid_16(SETTINGS_BLOCK_NAME), random_uuid());
    write_timeout(&identity, &manifest, 700_000, NOW_MS_BASE);
    append_login(&identity, &manifest, block, login, NOW_MS_BASE + 1);
    let settings_record = deterministic_uuid_16(SETTINGS_RECORD_TYPE);
    tombstone_record(
        &identity,
        &manifest,
        block,
        settings_record,
        DEVICE_UUID,
        NOW_MS_BASE + 10,
    )
    .expect("delete the settings record");

    write_timeout(&identity, &manifest, 800_000, NOW_MS_BASE + 3);
    assert_timeout_reads_back(&identity, &manifest, 800_000);
    live_record(&identity, &manifest, block, login);
    let (_, _, created_at_ms, last_mod_ms, _) =
        live_record(&identity, &manifest, block, settings_record);
    assert_eq!(
        (created_at_ms, last_mod_ms),
        (NOW_MS_BASE, NOW_MS_BASE + 11)
    );
    let records = read_block(&identity, &manifest, &block, true).expect("read block");
    assert_eq!(records.record_count(), 2, "the deleted copy is replaced");
}

/// Several records and none of them the settings record: nothing says which one
/// to read, so the defaults apply, with a warning.
#[test]
fn several_records_without_a_settings_record_fall_back_to_defaults_with_warning() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let block = deterministic_uuid_16(SETTINGS_BLOCK_NAME);
    let name = SETTINGS_BLOCK_NAME.to_string();
    create_block(&identity, &manifest, block, name, DEVICE_UUID, NOW_MS_BASE).unwrap();
    append_login(&identity, &manifest, block, random_uuid(), NOW_MS_BASE + 1);
    append_login(&identity, &manifest, block, random_uuid(), NOW_MS_BASE + 2);

    let (settings, warnings) = read_settings(&identity, &manifest).expect("read");
    assert_eq!(settings, Settings::default());
    let [SettingsWarning::Corrupt { detail }] = &warnings[..] else {
        panic!("expected one Corrupt warning, got {warnings:?}");
    };
    assert!(
        detail.as_str().starts_with("no settings record"),
        "{detail}"
    );
}

fn random_uuid() -> [u8; 16] {
    let mut uuid = [0u8; 16];
    OsRng.fill_bytes(&mut uuid);
    uuid
}

fn append_login(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    block: [u8; 16],
    record: [u8; 16],
    now_ms: u64,
) {
    let content = RecordContent {
        record_type: "login".to_string(),
        tags: vec!["moved".to_string()],
        fields: vec![FieldInput {
            name: "user".to_string(),
            value: FieldInputValue::Text(SecretString::from("alice")),
        }],
    };
    append_record(
        identity,
        manifest,
        block,
        record,
        content,
        DEVICE_UUID,
        now_ms,
    )
    .expect("append a login");
}

/// A live record as the clients read it: type, tags, both record clocks, and
/// each field's name, text and clock.
type ReadRecord = (String, Vec<String>, u64, u64, Vec<(String, String, u64)>);

fn live_record(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    block: [u8; 16],
    record: [u8; 16],
) -> ReadRecord {
    let block = read_block(identity, manifest, &block, false).expect("read block");
    let r = (0..block.record_count())
        .filter_map(|i| block.record_at(i))
        .find(|r| r.record_uuid() == record)
        .expect("the record is still live");
    let fields = (0..r.field_count())
        .filter_map(|i| r.field_at(i))
        .map(|f| (f.name(), f.expose_text().expect("text"), f.last_mod_ms()))
        .collect();
    (
        r.record_type(),
        r.tags(),
        r.created_at_ms(),
        r.last_mod_ms(),
        fields,
    )
}

fn assert_timeout_reads_back(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    timeout_ms: u64,
) {
    let (got, warnings) = read_settings(identity, manifest).expect("read");
    assert_eq!(got.auto_lock_timeout_ms, timeout_ms);
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// A write that finds no block with the settings name uses the one under the
/// fixed uuid and gives it its name back, or the next read would not find it.
#[test]
fn a_write_gives_a_renamed_settings_block_its_name_back() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let block = deterministic_uuid_16(SETTINGS_BLOCK_NAME);
    write_timeout(&identity, &manifest, 700_000, NOW_MS_BASE);
    let name = "Renamed by an older client".to_string();
    rename_block(
        &identity,
        &manifest,
        block,
        name,
        DEVICE_UUID,
        NOW_MS_BASE + 1,
    )
    .expect("rename");

    write_timeout(&identity, &manifest, 800_000, NOW_MS_BASE + 2);
    assert_timeout_reads_back(&identity, &manifest, 800_000);
}

fn write_timeout(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    auto_lock_timeout_ms: u64,
    now_ms: u64,
) {
    let settings = Settings {
        auto_lock_timeout_ms,
        ..Settings::default()
    };
    write_settings(identity, manifest, &settings, DEVICE_UUID, now_ms).expect("write settings");
}
