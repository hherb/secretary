//! #795: the app flow over a #788 folder, through the bridge.
//!
//! The folder is the one a sync tool leaves after A trashed block X while B,
//! not having seen the trash, wrote: B's manifest is canonical (still listing
//! X), A's manifest is a conflict copy, and A's `blocks/X -> trash/` move is
//! applied, so X's file is gone. Core accepts this at open (vault-format
//! §4.3, "Block files at open"; `core/tests/open_trashed_missing_block.rs`).
//! This test pins that no bridge path adds its own block-file check ahead of
//! core: `open_vault_with_password` succeeds, `sync_vault_with_session_in`
//! merges A's trash in, and a reopen sees X trashed.
//!
//! Every write goes through the bridge's public API, so the folder is what
//! the apps themselves would leave.

#[allow(dead_code)]
mod share_block_helpers;

use std::fs;
use std::path::{Path, PathBuf};

use secretary_core::vault::format_uuid_hyphenated;
use secretary_ffi_bridge::{
    list_trashed_blocks, open_vault_with_password, set_platform_state_dir,
    sync_vault_with_session_in, trash_block, OpenVaultOutput, SyncOutcomeDto,
};
use secretary_test_utils::{copy_dir_recursive, copy_dir_to_tempdir, golden_vault_001_password};

use share_block_helpers::{fixture_folder, save_one_record_block, NOW_MS_BASE};

/// A's per-vault device UUID. B is the fixture's device (`DEVICE_UUID`, which
/// `save_one_record_block` writes as), so the two clocks are concurrent.
const A_UUID: [u8; 16] = [0x0A; 16];
const X_BLOCK: [u8; 16] = [0xBB; 16];
const Y_BLOCK: [u8; 16] = [0xCC; 16];
const SEED_RECORD: [u8; 16] = [0xA0; 16];
const TRASH_MS: u64 = NOW_MS_BASE + 300;
const MERGE_MS: u64 = NOW_MS_BASE + 1_000;

fn open(folder: &Path) -> OpenVaultOutput {
    open_vault_with_password(folder, &golden_vault_001_password()).expect("open")
}

fn block_path(folder: &Path, block_uuid: &[u8; 16]) -> PathBuf {
    folder
        .join("blocks")
        .join(format!("{}.cbor.enc", format_uuid_hyphenated(block_uuid)))
}

fn is_trashed(out: &OpenVaultOutput, block_uuid: [u8; 16]) -> bool {
    out.manifest.find_block(&block_uuid).is_none()
        && list_trashed_blocks(&out.identity, &out.manifest)
            .expect("list_trashed_blocks")
            .iter()
            .any(|t| t.block_uuid == block_uuid)
}

/// A device's private replica of `base`, opened. The tempdir guard comes first.
fn fork(base: &Path) -> (tempfile::TempDir, OpenVaultOutput) {
    let tmp = copy_dir_to_tempdir(base);
    let out = open(tmp.path());
    (tmp, out)
}

#[test]
fn a_788_folder_opens_syncs_and_reopens_with_the_block_trashed() {
    // The app under test is A's: every open's §10 check reads A's state dir,
    // as the apps install theirs before any open (#746). Set once per
    // process; this binary holds only this test.
    let a_state = tempfile::tempdir().expect("A's state dir");
    set_platform_state_dir(a_state.path()).expect("set_platform_state_dir");

    // Common ancestor: golden_vault_001 plus blocks X and Y.
    let base = copy_dir_to_tempdir(&fixture_folder("golden_vault_001"));
    {
        let s = open(base.path());
        for (block, value) in [(X_BLOCK, "x"), (Y_BLOCK, "y")] {
            save_one_record_block(
                &s.identity,
                &s.manifest,
                block,
                SEED_RECORD,
                "f",
                value,
                NOW_MS_BASE + 100,
            );
        }
    }

    // B edits Y without seeing A's trash. B goes first: once A has synced,
    // A's baseline dominates the untouched base and B's fork's open would be
    // refused as a rollback.
    let (b_dir, b) = fork(base.path());
    save_one_record_block(
        &b.identity,
        &b.manifest,
        Y_BLOCK,
        SEED_RECORD,
        "f",
        "b",
        TRASH_MS,
    );
    drop(b);

    // A trashes X and syncs its own folder, so A's state dir remembers A's
    // clock.
    let (a_dir, a) = fork(base.path());
    trash_block(&a.identity, &a.manifest, X_BLOCK, A_UUID, TRASH_MS).expect("A trashes X");
    let first = sync_vault_with_session_in(
        a_state.path(),
        &a.identity,
        &a.manifest,
        A_UUID,
        TRASH_MS + 1,
    )
    .expect("A's first sync");
    assert!(matches!(first, SyncOutcomeDto::AppliedAutomatically));
    drop(a);

    // The cloud reconcile: B canonical, A's manifest a conflict copy, A's
    // move of X into trash/ applied.
    let shared = tempfile::tempdir().expect("tempdir");
    copy_dir_recursive(b_dir.path(), shared.path());
    fs::copy(
        a_dir.path().join("manifest.cbor.enc"),
        shared
            .path()
            .join("manifest.cbor.enc.sync-conflict-from-device-0a"),
    )
    .expect("A's manifest as a conflict copy");
    fs::remove_file(block_path(shared.path(), &X_BLOCK)).expect("drop X's file");
    fs::create_dir_all(shared.path().join("trash")).expect("trash dir");
    for e in fs::read_dir(a_dir.path().join("trash")).expect("A's trash") {
        let e = e.expect("trash entry");
        fs::copy(e.path(), shared.path().join("trash").join(e.file_name()))
            .expect("copy A's trash file");
    }

    let app = open(shared.path());
    assert!(
        app.manifest.find_block(&X_BLOCK).is_some(),
        "the open keeps the canonical manifest's listing of X"
    );

    // A's app: its remembered clock is concurrent with B's canonical one, so
    // the pass merges A's copy in.
    let outcome = sync_vault_with_session_in(
        a_state.path(),
        &app.identity,
        &app.manifest,
        A_UUID,
        MERGE_MS,
    )
    .expect("sync through the session");
    assert!(
        matches!(
            outcome,
            SyncOutcomeDto::SilentMerge | SyncOutcomeDto::MergedClean
        ),
        "expected a merge, got {outcome:?}"
    );
    assert!(is_trashed(&app, X_BLOCK), "the session adopts the merge");
    assert!(app.manifest.find_block(&Y_BLOCK).is_some());
    drop(app);

    let reopened = open(shared.path());
    assert!(is_trashed(&reopened, X_BLOCK), "the reopen sees X trashed");
    assert!(reopened.manifest.find_block(&Y_BLOCK).is_some());
}
