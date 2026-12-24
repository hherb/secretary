//! Integration tests for `save_block` against a writable copy of
//! `golden_vault_001`. Each test gets its own tempdir so save mutations
//! never reach the on-disk fixture.
//!
//! KAT source of truth: `core/tests/data/golden_vault_001_inputs.json`.

use std::fs;

#[allow(dead_code)]
mod isolated_state;

use isolated_state::open_vault_with_password;
use secretary_core::crypto::secret::{SecretBytes, SecretString};
use secretary_ffi_bridge::{
    read_block, save_block, BlockInput, FfiVaultError, FieldInput, FieldInputValue,
    OpenVaultManifest, RecordInput, UnlockedIdentity,
};
use secretary_test_utils::{copy_dir_to_tempdir, core_test_data_dir, golden_vault_001_password};

// ---------------------------------------------------------------------------
// Test fixture: writable golden_vault_001 copy
// ---------------------------------------------------------------------------

/// Open a writable copy of golden_vault_001 in a fresh tempdir. The
/// tempdir is returned alongside the handles so the caller holds it
/// alive for the test's duration; dropping it cleans up the directory.
fn fresh_writable_vault() -> (tempfile::TempDir, UnlockedIdentity, OpenVaultManifest) {
    let tmp = copy_dir_to_tempdir(&core_test_data_dir().join("golden_vault_001"));
    let out = open_vault_with_password(tmp.path(), &golden_vault_001_password())
        .expect("open writable copy of golden_vault_001");
    (tmp, out.identity, out.manifest)
}

// Pinned UUIDs / timestamps for deterministic test inputs. These are
// distinct from golden_vault_001's existing block (whose UUID is
// 11223344-5566-7788-99aa-bbccddeeff00 per tests/read_block.rs).
const NEW_BLOCK_UUID: [u8; 16] = [0xAB; 16];
const NEW_RECORD_UUID: [u8; 16] = [0xCD; 16];
const DEVICE_UUID: [u8; 16] = [0x07; 16];
const NOW_MS_BASE: u64 = 1_715_000_000_000;

// ---------------------------------------------------------------------------
// Round-trip: insert + read back
// ---------------------------------------------------------------------------

#[test]
fn save_block_insert_round_trips_through_read_block() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let pre_count = manifest.block_count();

    let input = BlockInput {
        block_uuid: NEW_BLOCK_UUID,
        block_name: "Notes".to_string(),
        records: vec![RecordInput {
            record_uuid: NEW_RECORD_UUID,
            record_type: String::new(),
            tags: Vec::new(),
            fields: vec![
                FieldInput {
                    name: "title".to_string(),
                    value: FieldInputValue::Text(SecretString::from("wifi password")),
                },
                FieldInput {
                    name: "key".to_string(),
                    value: FieldInputValue::Bytes(SecretBytes::from(vec![0xDE, 0xAD, 0xBE, 0xEF])),
                },
            ],
        }],
    };

    save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).expect("save_block");
    assert_eq!(manifest.block_count(), pre_count + 1);
    let summary = manifest
        .find_block(&NEW_BLOCK_UUID)
        .expect("block findable in manifest");
    assert_eq!(summary.block_name, "Notes");

    let output = read_block(&identity, &manifest, &NEW_BLOCK_UUID, false).expect("read_block");
    assert_eq!(output.record_count(), 1);
    let record = output.record_at(0).expect("record present");
    assert_eq!(record.field_count(), 2);
    let title = record.field_by_name("title").expect("title field present");
    assert_eq!(title.expose_text().as_deref(), Some("wifi password"));
    let key = record.field_by_name("key").expect("key field present");
    assert_eq!(key.expose_bytes(), Some(vec![0xDE, 0xAD, 0xBE, 0xEF]));
}

// ---------------------------------------------------------------------------
// Update path: same block_uuid replaces the existing entry
// ---------------------------------------------------------------------------

#[test]
fn save_block_update_replaces_existing_entry_and_advances_clock() {
    let (_tmp, identity, manifest) = fresh_writable_vault();

    let v1 = BlockInput {
        block_uuid: NEW_BLOCK_UUID,
        block_name: "v1".to_string(),
        records: vec![],
    };
    save_block(&identity, &manifest, v1, DEVICE_UUID, NOW_MS_BASE).expect("first save");
    let after_v1 = manifest.find_block(&NEW_BLOCK_UUID).expect("v1 present");
    let created_at_v1 = after_v1.created_at_ms;

    let v2 = BlockInput {
        block_uuid: NEW_BLOCK_UUID,
        block_name: "v2".to_string(),
        records: vec![],
    };
    save_block(&identity, &manifest, v2, DEVICE_UUID, NOW_MS_BASE + 1_000).expect("second save");
    let after_v2 = manifest.find_block(&NEW_BLOCK_UUID).expect("v2 present");
    assert_eq!(
        after_v2.block_name, "v2",
        "block_name should reflect the second save",
    );
    assert_eq!(
        after_v2.created_at_ms, created_at_v1,
        "created_at_ms must be preserved across updates",
    );
    assert!(
        after_v2.last_modified_ms > after_v1.last_modified_ms,
        "last_modified_ms must advance",
    );
}

// ---------------------------------------------------------------------------
// Empty records vec is allowed
// ---------------------------------------------------------------------------

#[test]
fn save_block_with_empty_records_succeeds() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    let pre_count = manifest.block_count();
    let input = BlockInput {
        block_uuid: NEW_BLOCK_UUID,
        block_name: "empty".to_string(),
        records: vec![],
    };
    save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).expect("empty save");
    assert_eq!(manifest.block_count(), pre_count + 1);
    let summary = manifest
        .find_block(&NEW_BLOCK_UUID)
        .expect("block findable");
    assert_eq!(summary.block_name, "empty");
}

// ---------------------------------------------------------------------------
// Persists across re-open
// ---------------------------------------------------------------------------

#[test]
fn save_block_persists_to_disk_visible_to_fresh_open() {
    let tmp;
    {
        let (held_tmp, identity, manifest) = fresh_writable_vault();
        let input = BlockInput {
            block_uuid: NEW_BLOCK_UUID,
            block_name: "persisted".to_string(),
            records: vec![RecordInput {
                record_uuid: NEW_RECORD_UUID,
                record_type: String::new(),
                tags: Vec::new(),
                fields: vec![FieldInput {
                    name: "k".to_string(),
                    value: FieldInputValue::Text(SecretString::from("v")),
                }],
            }],
        };
        save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).expect("save");
        // Drop the original handles by ending the inner scope; tmp lives on.
        identity.wipe();
        manifest.wipe();
        tmp = held_tmp;
    }

    // Re-open the same on-disk vault.
    let out2 = open_vault_with_password(tmp.path(), &golden_vault_001_password()).expect("re-open");
    let summary = out2
        .manifest
        .find_block(&NEW_BLOCK_UUID)
        .expect("block visible on re-open");
    assert_eq!(summary.block_name, "persisted");
    let output = read_block(&out2.identity, &out2.manifest, &NEW_BLOCK_UUID, false).expect("read");
    let r = output.record_at(0).expect("record present");
    assert_eq!(
        r.field_by_name("k").unwrap().expose_text().as_deref(),
        Some("v")
    );
}

// ---------------------------------------------------------------------------
// Wiped-handle short-circuits (CorruptVault)
// ---------------------------------------------------------------------------

#[test]
fn save_block_on_wiped_manifest_returns_corrupt_vault() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    manifest.wipe();
    let input = BlockInput {
        block_uuid: NEW_BLOCK_UUID,
        block_name: "x".to_string(),
        records: vec![],
    };
    let err = save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).unwrap_err();
    match err {
        FfiVaultError::CorruptVault { detail } => {
            assert!(
                detail.as_str().contains("manifest"),
                "detail should name the manifest handle: {detail}",
            );
        }
        other => panic!("expected CorruptVault, got: {other:?}"),
    }
}

#[test]
fn save_block_on_wiped_identity_returns_corrupt_vault() {
    let (_tmp, identity, manifest) = fresh_writable_vault();
    identity.wipe();
    let input = BlockInput {
        block_uuid: NEW_BLOCK_UUID,
        block_name: "x".to_string(),
        records: vec![],
    };
    let err = save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE).unwrap_err();
    match err {
        FfiVaultError::CorruptVault { detail } => {
            assert!(
                detail.as_str().contains("identity"),
                "detail should name the identity handle: {detail}",
            );
        }
        other => panic!("expected CorruptVault, got: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Failure invariant: chmod the vault folder read-only; assert in-memory unchanged
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn save_block_failure_leaves_in_memory_manifest_unchanged() {
    use std::os::unix::fs::PermissionsExt;

    let (tmp, identity, manifest) = fresh_writable_vault();
    let pre_count = manifest.block_count();

    // chmod the vault folder read-only so write_atomic / create_dir_all
    // for blocks/ fails. Any path that reaches an I/O failure inside
    // core::save_block surfaces as FolderInvalid via map_core_vault_error.
    let mut perms = fs::metadata(tmp.path()).unwrap().permissions();
    perms.set_mode(0o555);
    fs::set_permissions(tmp.path(), perms).unwrap();

    let input = BlockInput {
        block_uuid: NEW_BLOCK_UUID,
        block_name: "doomed".to_string(),
        records: vec![],
    };
    let result = save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE);

    // Restore writable perms so TempDir's Drop can clean up.
    let mut restored = fs::metadata(tmp.path()).unwrap().permissions();
    restored.set_mode(0o755);
    fs::set_permissions(tmp.path(), restored).unwrap();

    // The save must have failed with a typed error — either FolderInvalid
    // (the create_dir_all / write_atomic path) or SaveCryptoFailure (if
    // the failure manifested upstream of IO). Both are acceptable for
    // the failure-invariant property.
    let err = result.expect_err("save_block must fail on a read-only vault folder");
    assert!(
        matches!(
            err,
            FfiVaultError::FolderInvalid { .. } | FfiVaultError::SaveCryptoFailure { .. },
        ),
        "expected FolderInvalid or SaveCryptoFailure, got: {err:?}",
    );

    // CRITICAL: in-memory state must equal pre-call state.
    assert_eq!(
        manifest.block_count(),
        pre_count,
        "block_count() must be unchanged after a failed save",
    );
    assert!(
        manifest.find_block(&NEW_BLOCK_UUID).is_none(),
        "the new block_uuid must not appear in the manifest after a failed save",
    );
}

// ---------------------------------------------------------------------------
// Property: arbitrary BlockInput shapes round-trip through save → read
// ---------------------------------------------------------------------------

/// Each case opens a fresh writable copy of `golden_vault_001`, so cases
/// never share on-disk state. That open is cheap: the fixture's own
/// `vault.toml` pins Argon2id at m=8 MiB, t=1 (far below the v1 creation
/// floor), so a case costs tens of milliseconds, not the ~1 s a
/// creation-strength vault would. This was held at 16 on the assumption
/// that it was ~1 s (#38); measured, 64 cases take a few seconds.
const PROPTEST_CASES: u32 = 64;

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(PROPTEST_CASES))]

    /// Property: any well-formed [`BlockInput`] saved via [`save_block`]
    /// reads back through [`read_block`] with the same record count,
    /// and each record's `record_type` and `tags` (#141) survive the
    /// full save → encrypt → atomic-write → re-open → decode → decrypt path.
    #[test]
    fn block_input_round_trips_through_save_and_read(
        block_uuid in proptest::prelude::any::<[u8; 16]>(),
        block_name in "[a-z]{1,32}",
        records in proptest::collection::vec(arb_record_input(), 0..4),
    ) {
        let (_tmp, identity, manifest) = fresh_writable_vault();
        let record_count = records.len();
        // Snapshot the record_uuid → (record_type, tags) mapping before the
        // BlockInput is consumed by save_block (it's moved into the call).
        let expected_meta: Vec<([u8; 16], String, Vec<String>)> = records
            .iter()
            .map(|r| (r.record_uuid, r.record_type.clone(), r.tags.clone()))
            .collect();
        let input = BlockInput {
            block_uuid,
            block_name,
            records,
        };
        save_block(&identity, &manifest, input, DEVICE_UUID, NOW_MS_BASE)
            .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("save failed: {e:?}")))?;

        let output = read_block(&identity, &manifest, &block_uuid, false)
            .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("read failed: {e:?}")))?;
        proptest::prop_assert_eq!(output.record_count() as usize, record_count);

        // Guard the #141 fields: record_type and tags must round-trip.
        // Match records by record_uuid so ordering differences don't mask bugs.
        for (record_uuid, exp_type, exp_tags) in &expected_meta {
            // Find the matching read-back record by UUID.
            let maybe_rec = (0..output.record_count())
                .map(|i| output.record_at(i).expect("record present"))
                .find(|r| r.record_uuid() == *record_uuid);
            let rec = match maybe_rec {
                Some(r) => r,
                None => {
                    return Err(proptest::test_runner::TestCaseError::fail(
                        format!("record_uuid {:?} missing from read-back output", record_uuid),
                    ));
                }
            };
            proptest::prop_assert_eq!(
                &rec.record_type(),
                exp_type,
                "record_type mismatch for record_uuid {:?}", record_uuid,
            );
            proptest::prop_assert_eq!(
                &rec.tags(),
                exp_tags,
                "tags mismatch for record_uuid {:?}", record_uuid,
            );
        }
    }
}

/// Strategy: arbitrary [`FieldInput`]. Lowercase-letter names and printable
/// ASCII text values keep generated inputs small and debuggable; the
/// round-trip property does not depend on field-content domain.
fn arb_field_input() -> impl proptest::strategy::Strategy<Value = FieldInput> {
    use proptest::prelude::*;

    let name = "[a-z]{1,16}";
    let text_value = "[ -~]{0,64}";
    let bytes_value = proptest::collection::vec(any::<u8>(), 0..64);
    (
        name.prop_map(String::from),
        prop_oneof![
            text_value.prop_map(|s| FieldInputValue::Text(SecretString::from(s))),
            bytes_value.prop_map(|b| FieldInputValue::Bytes(SecretBytes::from(b))),
        ],
    )
        .prop_map(|(name, value)| FieldInput { name, value })
}

/// Strategy: arbitrary [`RecordInput`] with 0..4 fields, an arbitrary
/// `record_type` (lowercase letters, up to 16 chars, may be empty), and an
/// arbitrary `tags` list (0..4 tags, each 1..8 lowercase letters). Exercises
/// the #141 fields through the full save→read round-trip.
fn arb_record_input() -> impl proptest::strategy::Strategy<Value = RecordInput> {
    use proptest::prelude::*;

    (
        any::<[u8; 16]>(),
        "[a-z]{0,16}",
        proptest::collection::vec("[a-z]{1,8}", 0..4),
        proptest::collection::vec(arb_field_input(), 0..4),
    )
        .prop_map(|(record_uuid, record_type, tags, fields)| RecordInput {
            record_uuid,
            record_type,
            tags,
            fields,
        })
}

// ---------------------------------------------------------------------------
// #141: record_type + tags round-trip
// ---------------------------------------------------------------------------

#[test]
fn save_block_preserves_record_type_and_tags_141() {
    // #141: RecordInput now carries record_type + tags; a saved record must
    // read back with both intact (previously hardcoded empty).
    use secretary_core::crypto::secret::SecretString;
    use secretary_ffi_bridge::{
        read_block, save_block, BlockInput, FieldInput, FieldInputValue, RecordInput,
    };

    let (_tmp, identity, manifest) = fresh_writable_vault();

    let block_uuid = [0x11u8; 16];
    let record_uuid = [0x22u8; 16];
    let input = BlockInput {
        block_uuid,
        block_name: "Logins".to_string(),
        records: vec![RecordInput {
            record_uuid,
            record_type: "login".to_string(),
            tags: vec!["work".to_string(), "email".to_string()],
            fields: vec![FieldInput {
                name: "username".to_string(),
                value: FieldInputValue::Text(SecretString::from("alice")),
            }],
        }],
    };
    save_block(&identity, &manifest, input, [0x07u8; 16], 1_715_000_000_000).expect("save");

    let out = read_block(&identity, &manifest, &block_uuid, false).expect("read");
    let rec = out.record_at(0).expect("record 0");
    assert_eq!(
        rec.record_type(),
        "login",
        "record_type must round-trip (#141)"
    );
    assert_eq!(
        rec.tags(),
        vec!["work".to_string(), "email".to_string()],
        "tags must round-trip (#141)"
    );
    out.wipe();
}

// The mid-call wipe race test (issue #35) lives in the sibling
// `save_block_mid_call_race.rs` integration-test bin (#772).
