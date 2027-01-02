//! Fixtures for `sync_merge_vetoes.rs` (C.1.1b), moved out
//! verbatim (#836) so the test binary stays under the 500-line split
//! threshold: the shared constants, the live / tombstoned record pair, and
//! the [`VetoFixture`] every veto test starts from.

use std::collections::BTreeMap;

use secretary_core::crypto::secret::SecretString;
use secretary_core::sync::{prepare_merge, sync_once, SyncOutcome, SyncState};
use secretary_core::unlock::open_with_password;
use secretary_core::vault::block::VectorClockEntry;
use secretary_core::vault::{open_vault, Record, RecordField, RecordFieldValue, Unlocker};

use crate::fixtures::{self, extract_vault_uuid};
use crate::sync_helpers::{self, TEST_MERGING_DEVICE};

/// Record UUID shared across every veto test. Single byte
/// (`0xAA`) replicated 16× so the bytes stay readable in failing-test
/// output.
pub const VETO_RECORD_UUID: [u8; 16] = [0xAA; 16];
/// Canonical device clock anchor. The local edit (live record) carries
/// `last_mod_ms = LOCAL_LAST_MOD_MS` and the canonical block's
/// `vector_clock_summary` references this device.
pub const CANONICAL_DEVICE_UUID: [u8; 16] = [0x0A; 16];
/// Sibling device clock anchor. The peer's tombstone carries
/// `tombstoned_at_ms = DISK_TOMBSTONE_AT_MS` and the sibling block's
/// `vector_clock_summary` references this device.
pub const SIBLING_DEVICE_UUID: [u8; 16] = [0x0B; 16];
/// Local device clock anchor. Distinct from canonical / sibling so the
/// `SyncState.highest_vector_clock_seen` vs disk-manifest clock is
/// `Concurrent` (sync_once precondition for `ConcurrentDetected`).
const LOCAL_DEVICE_UUID: [u8; 16] = [0x0C; 16];
/// Live record `last_mod_ms` — strictly less than `DISK_TOMBSTONE_AT_MS`
/// so the peer's tombstone is "after" the local edit and the per-record
/// veto pass fires.
const LOCAL_LAST_MOD_MS: u64 = 100;
/// The live local record's one field value.
pub const LOCAL_FIELD_TEXT: &str = "local";
/// Sibling tombstone timestamp. Strictly greater than `LOCAL_LAST_MOD_MS`
/// so `tombstone_veto_set` returns `Some(_)`.
pub const DISK_TOMBSTONE_AT_MS: u64 = 200;
/// Commit timestamp passed to `commit_with_decisions`.
pub const COMMIT_NOW_MS: u64 = 1_000_000;
/// Sibling manifest filename — must start with `manifest.cbor.enc` per
/// `enumerate_manifest_siblings`. The Syncthing-style suffix is used
/// throughout the C.1.1a / C.1.1b tests for consistency.
const SIBLING_MANIFEST_FILENAME: &str = "manifest.cbor.enc.sync-conflict-from-device-bb";
/// Sibling block-file suffix — must start with a non-empty separator so
/// the resulting filename is recognised by `enumerate_block_siblings`.
const SIBLING_BLOCK_SUFFIX: &str = ".sync-conflict-from-device-bb";

/// Build the LIVE local record carried by the canonical block. One
/// field with a synthetic key so the tombstone-veto check sees a non-
/// empty `last_modifier_device` signal.
fn live_record() -> Record {
    let mut fields = BTreeMap::new();
    fields.insert(
        "k".to_string(),
        RecordField {
            value: RecordFieldValue::Text(SecretString::from(LOCAL_FIELD_TEXT)),
            last_mod: LOCAL_LAST_MOD_MS,
            device_uuid: CANONICAL_DEVICE_UUID,
            unknown: BTreeMap::new(),
        },
    );
    Record {
        record_uuid: VETO_RECORD_UUID,
        record_type: "kv".to_string(),
        fields,
        tags: Vec::new(),
        created_at_ms: 50,
        last_mod_ms: LOCAL_LAST_MOD_MS,
        tombstone: false,
        tombstoned_at_ms: 0,
        unknown: BTreeMap::new(),
    }
}

/// Build the TOMBSTONED peer record carried by the sibling block. Its
/// `last_mod_ms`, the death clock the merge reads, is strictly greater
/// than `LOCAL_LAST_MOD_MS` so the per-record veto pass fires
/// (`tombstone_veto_set`'s strict-greater branch).
pub fn tombstoned_record() -> Record {
    let mut fields = BTreeMap::new();
    fields.insert(
        "k".to_string(),
        RecordField {
            value: RecordFieldValue::Text(SecretString::from("ignored")),
            last_mod: DISK_TOMBSTONE_AT_MS,
            device_uuid: SIBLING_DEVICE_UUID,
            unknown: BTreeMap::new(),
        },
    );
    Record {
        record_uuid: VETO_RECORD_UUID,
        record_type: "kv".to_string(),
        fields,
        tags: Vec::new(),
        created_at_ms: 50,
        last_mod_ms: DISK_TOMBSTONE_AT_MS,
        tombstone: true,
        tombstoned_at_ms: DISK_TOMBSTONE_AT_MS,
        unknown: BTreeMap::new(),
    }
}

/// What every veto test starts from; `_tmp` must outlive the test.
pub struct VetoFixture {
    pub folder: std::path::PathBuf,
    pub identity: secretary_core::unlock::UnlockedIdentity,
    bundle: secretary_core::sync::VaultBundle,
    plan: secretary_core::sync::DiffPlan,
    _tmp: tempfile::TempDir,
}

impl VetoFixture {
    pub fn prepare_merge(&self) -> secretary_core::sync::DraftMerge {
        prepare_merge(
            &self.folder,
            &self.identity,
            &self.bundle,
            &self.plan,
            TEST_MERGING_DEVICE,
        )
        .expect("prepare_merge")
    }
}

/// Build the [`VetoFixture`]: copy golden_vault_001 + force per-block
/// divergence on the first block + open the identity + run `sync_once`
/// + assert `ConcurrentDetected`.
pub fn make_veto_fixture() -> VetoFixture {
    make_veto_fixture_with(tombstoned_record())
}

/// [`make_veto_fixture`] with the sibling block holding `peer_record` in
/// place of the well-formed [`tombstoned_record`].
pub fn make_veto_fixture_with(peer_record: Record) -> VetoFixture {
    // Discover the golden vault's first block_uuid in a throwaway open.
    let (probe_folder, _probe_tmp) = sync_helpers::fresh_vault_with_clock(Vec::new());
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&probe_folder);

    let canonical_block_clock = vec![VectorClockEntry {
        device_uuid: CANONICAL_DEVICE_UUID,
        counter: 1,
    }];
    let sibling_block_clock = vec![VectorClockEntry {
        device_uuid: SIBLING_DEVICE_UUID,
        counter: 1,
    }];

    let (folder, tmp) = sync_helpers::fresh_vault_two_concurrent_blocks(
        block_uuid,
        sync_helpers::BlockCopy {
            records: vec![live_record()],
            block_clock: canonical_block_clock.clone(),
            manifest_clock: canonical_block_clock,
        },
        sync_helpers::BlockCopy {
            records: vec![peer_record],
            block_clock: sibling_block_clock.clone(),
            manifest_clock: sibling_block_clock,
        },
        sync_helpers::SiblingFiles {
            manifest_filename: SIBLING_MANIFEST_FILENAME,
            block_suffix: SIBLING_BLOCK_SUFFIX,
        },
        COMMIT_NOW_MS,
    );

    let password = fixtures::golden_vault_001_password();
    let vt_bytes = std::fs::read(folder.join("vault.toml")).expect("read vault.toml");
    let bundle_bytes =
        std::fs::read(folder.join("identity.bundle.enc")).expect("read identity bundle");
    let identity =
        open_with_password(&vt_bytes, &bundle_bytes, &password).expect("open_with_password");

    let vault_uuid = extract_vault_uuid(&folder);
    let local_clock = vec![VectorClockEntry {
        device_uuid: LOCAL_DEVICE_UUID,
        counter: 1,
    }];
    let state = SyncState::new(vault_uuid, local_clock).expect("SyncState::new");

    let outcome = sync_once(&folder, &identity, &state, 0u64).expect("sync_once");
    let (bundle, plan) = match outcome {
        SyncOutcome::ConcurrentDetected { bundle, plan, .. } => (bundle, plan),
        other => panic!("expected ConcurrentDetected, got {other:?}"),
    };
    assert!(
        !plan.diverging_blocks.is_empty(),
        "veto fixture must force per-block divergence — plan.diverging_blocks is empty",
    );

    VetoFixture {
        folder,
        identity,
        bundle,
        plan,
        _tmp: tmp,
    }
}

/// Read the canonical block file post-commit and return the records
/// inside. Used by the `KeepLocal` / `AcceptTombstone` tests to assert the on-disk record
/// state matches the caller's decision.
pub fn read_canonical_block_records(folder: &std::path::Path, block_uuid: [u8; 16]) -> Vec<Record> {
    let password = fixtures::golden_vault_001_password();
    let open = open_vault(folder, Unlocker::Password(&password), None).expect("post-commit open");
    let block_path = sync_helpers::block_file_path(folder, &block_uuid);
    let bytes = std::fs::read(&block_path).expect("read post-commit canonical block");
    let plaintext =
        sync_helpers::decrypt_block_using_open(&open, &bytes).expect("decrypt post-commit block");
    plaintext.records
}
