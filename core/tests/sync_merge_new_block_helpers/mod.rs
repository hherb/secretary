//! Fixtures for `sync_merge_new_block.rs` (#781), moved out verbatim (#960)
//! so the test binary stays under the 500-line split threshold: the shared
//! constants and the vault-building and merge-driving helpers.

use secretary_core::sync::{
    prepare_merge, sync_once, DiffPlan, SyncError, SyncOutcome, SyncState, VaultBundle,
};
use secretary_core::unlock::{open_with_password, UnlockedIdentity};
use secretary_core::vault::block::VectorClockEntry;
use secretary_core::vault::{open_vault, BlockEntry, Unlocker};

use crate::fixtures::{self, extract_vault_uuid};
use crate::sync_helpers;

pub const CANONICAL_DEVICE: [u8; 16] = [0x0A; 16];
pub const SIBLING_DEVICE: [u8; 16] = [0x0B; 16];
const LOCAL_SEEN_DEVICE: [u8; 16] = [0x0C; 16];
pub const MERGING_DEVICE: [u8; 16] = [0x0D; 16];
pub const THIRD_DEVICE: [u8; 16] = [0x0E; 16];
/// The device that edits the new block again before its manifest lands.
pub const NEWER_EDIT_DEVICE: [u8; 16] = [0x0F; 16];
pub const NEWER_RECORD: [u8; 16] = [0xCC; 16];
pub const NEWER_LAST_MOD_MS: u64 = 300;
pub const SIBLING_MANIFEST: &str = "manifest.cbor.enc.sync-conflict-from-device-bb";
const SIBLING_BLOCK_SUFFIX: &str = ".sync-conflict-from-device-bb";
pub const SIBLING_FILES: sync_helpers::SiblingFiles<'static> = sync_helpers::SiblingFiles {
    manifest_filename: SIBLING_MANIFEST,
    block_suffix: SIBLING_BLOCK_SUFFIX,
};
pub const THIRD_MANIFEST: &str = "manifest.cbor.enc.sync-conflict-from-device-ee";
pub const COMMIT_NOW_MS: u64 = 1_000_000;
pub const FIXTURE_NOW_MS: u64 = 500_000;
/// The record one copy holds live and the other tombstones.
pub const TOMBSTONED_RECORD: [u8; 16] = [0xAA; 16];
pub const LIVE_LAST_MOD_MS: u64 = 100;
pub const TOMBSTONE_AT_MS: u64 = 200;

pub fn vc(device_uuid: [u8; 16], counter: u64) -> VectorClockEntry {
    VectorClockEntry {
        device_uuid,
        counter,
    }
}

pub fn identity_for(folder: &std::path::Path) -> UnlockedIdentity {
    let password = fixtures::golden_vault_001_password();
    let vt = std::fs::read(folder.join("vault.toml")).expect("read vault.toml");
    let bundle = std::fs::read(folder.join("identity.bundle.enc")).expect("read bundle");
    open_with_password(&vt, &bundle, &password).expect("open_with_password")
}

pub fn open_entries(folder: &std::path::Path) -> Vec<BlockEntry> {
    let password = fixtures::golden_vault_001_password();
    open_vault(folder, Unlocker::Password(&password), None)
        .expect("open_vault")
        .manifest
        .blocks
}

/// Drive `sync_once` to `ConcurrentDetected` from a local clock no copy holds.
pub fn concurrent_bundle(
    folder: &std::path::Path,
    identity: &UnlockedIdentity,
) -> (VaultBundle, DiffPlan) {
    let state = SyncState::new(extract_vault_uuid(folder), vec![vc(LOCAL_SEEN_DEVICE, 1)])
        .expect("SyncState::new");
    match sync_once(folder, identity, &state, 0).expect("sync_once") {
        SyncOutcome::ConcurrentDetected { bundle, plan, .. } => (bundle, plan),
        other => panic!("expected ConcurrentDetected, got {other:?}"),
    }
}

/// The golden vault with its first block present only in a concurrent copy
/// manifest: the canonical manifest lists it in neither `blocks` nor `trash`.
/// Returns the folder, the block and the copy's entry for it.
pub fn vault_with_a_block_only_the_copy_holds(
) -> (std::path::PathBuf, tempfile::TempDir, BlockEntry) {
    let (folder, tmp) = sync_helpers::fresh_vault_with_clock(Vec::new());
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&folder);
    let copy_entry = open_entries(&folder)
        .into_iter()
        .find(|b| b.block_uuid == block_uuid)
        .expect("golden block entry");
    sync_helpers::write_manifest_at(
        &folder,
        SIBLING_MANIFEST,
        vec![vc(SIBLING_DEVICE, 1)],
        &sync_helpers::SIBLING_NONCE_B,
    );
    sync_helpers::write_manifest_at_with(
        &folder,
        sync_helpers::MANIFEST_FILENAME,
        vec![vc(CANONICAL_DEVICE, 1)],
        // Not CANONICAL_NONCE_A: `fresh_vault_with_clock` signed under it.
        &sync_helpers::SIBLING_NONCE_C,
        |m| m.blocks.retain(|b| b.block_uuid != block_uuid),
    );
    (folder, tmp, copy_entry)
}

/// The merged entry is the copy's, rewritten by the commit: same block, name,
/// creation time and clock (the copy's version is adopted whole, no tick).
pub fn assert_carried(folder: &std::path::Path, copy_entry: &BlockEntry) {
    let merged = open_entries(folder)
        .into_iter()
        .find(|b| b.block_uuid == copy_entry.block_uuid)
        .expect("the copy-only block reaches the merged manifest");
    assert_eq!(merged.created_at_ms, copy_entry.created_at_ms);
    assert_eq!(merged.block_name, copy_entry.block_name);
    assert_eq!(merged.vector_clock_summary, copy_entry.vector_clock_summary);
}

pub fn expect_unavailable(
    folder: &std::path::Path,
    identity: &UnlockedIdentity,
    block_uuid: [u8; 16],
) {
    let (bundle, plan) = concurrent_bundle(folder, identity);
    match prepare_merge(folder, identity, &bundle, &plan, MERGING_DEVICE) {
        Err(SyncError::BlockCopyUnavailable { block_uuid: got }) => assert_eq!(got, block_uuid),
        other => panic!("expected BlockCopyUnavailable, got {other:?}"),
    }
}
