//! #941: `VaultBundle::unusable_files` end to end (#792).
//!
//! Ingest records the first block file it found unusable for each block, and
//! `prepare_merge`'s `BlockCopyUnavailable` warn line names it. The unit
//! tests in `sync/prepare/completeness.rs` and `sync/ingest/trashed.rs` pin
//! the lookup and the not-found arm; these pin what they cannot reach: that
//! `prepare_merge` hands both refusal checks the bundle's map, and that a
//! trashed-file search which finds its file records nothing for the
//! candidates it rejected first (that needs an authentic trashed envelope).
//! Diagnostics only: neither can change a verdict.
#![forbid(unsafe_code)]

mod convergence_helpers;
mod fixtures;
mod sync_helpers;

use std::path::{Path, PathBuf};

use convergence_helpers::{
    bundle_as, captured_first_unusable, reconcile, Baseline, Device, SharedFolder,
};
use secretary_core::sync::{prepare_merge, SyncError, UnusableCause, UnusableFile};

const A_UUID: [u8; 16] = [0x0A; 16];
const B_UUID: [u8; 16] = [0x0B; 16];
const X_BLOCK: [u8; 16] = [0xBB; 16];
const Y_BLOCK: [u8; 16] = [0xCC; 16];
const SEED_RECORD: [u8; 16] = [0xA0; 16];
const A_RECORD: [u8; 16] = [0xA1; 16];
const B_RECORD: [u8; 16] = [0xB1; 16];
const TRASH_MS: u64 = 300;
const MERGE_MS: u64 = 1_000;

/// A baseline holding blocks X and Y, one record each.
fn seeded() -> Baseline {
    let baseline = Baseline::create();
    let mut s = Device::fork(&baseline, A_UUID, 0xA0);
    s.edit_text_field(X_BLOCK, SEED_RECORD, "f", "x", 100);
    s.edit_text_field(Y_BLOCK, SEED_RECORD, "f", "y", 100);
    convergence_helpers::baseline_from_seeded(baseline, &s)
}

/// A edits then trashes X while B edits X; B is canonical, A's manifest a
/// conflict copy. Deciding the collision needs A's trashed file, which the
/// shared folder does not hold.
fn trash_collision() -> (Baseline, Device, Device, SharedFolder) {
    let baseline = seeded();
    let mut a = Device::fork(&baseline, A_UUID, 0xA0);
    let mut b = Device::fork(&baseline, B_UUID, 0xB0);
    a.edit_text_field(X_BLOCK, A_RECORD, "f", "a", 200);
    a.trash_block(X_BLOCK, TRASH_MS);
    b.edit_text_field(X_BLOCK, B_RECORD, "f", "b", 200);
    let shared = reconcile(&b, Some(&a), Y_BLOCK);
    (baseline, a, b, shared)
}

/// Where the trashed file of X is looked for first.
fn trash_path(shared: &Path) -> PathBuf {
    let own = sync_helpers::block_file_path(shared, &X_BLOCK);
    let name = own.file_name().expect("name").to_string_lossy();
    shared.join("trash").join(format!("{name}.{TRASH_MS}"))
}

/// The missing trashed file is recorded, and the trash-collision refusal
/// names it: `prepare_merge` passes the bundle's map, not an empty one.
#[test]
fn a_trash_collision_refusal_names_the_missing_trashed_file() {
    let (baseline, a, _b, shared) = trash_collision();
    let (identity, bundle, plan) = bundle_as(&baseline, shared.folder(), &a, MERGE_MS);
    let want = UnusableFile {
        path: trash_path(shared.folder()),
        cause: UnusableCause::Read(std::io::ErrorKind::NotFound),
    };
    assert_eq!(bundle.unusable_files.get(&X_BLOCK), Some(&want));

    let (draft, logged) = captured_first_unusable(|| {
        prepare_merge(shared.folder(), &identity, &bundle, &plan, a.device_uuid())
    });
    assert!(matches!(
        draft,
        Err(SyncError::BlockCopyUnavailable { block_uuid }) if block_uuid == X_BLOCK
    ));
    assert_eq!(logged, vec![want.to_string()]);
}

/// A and B edit X concurrently and A's version arrives as a sibling that
/// fails authentication. The uncovered-copy refusal names that sibling:
/// `prepare_merge` passes the bundle's map, not an empty one.
#[test]
fn an_uncovered_copy_refusal_names_the_sibling_that_failed_authentication() {
    let baseline = seeded();
    let mut a = Device::fork(&baseline, A_UUID, 0xA0);
    let mut b = Device::fork(&baseline, B_UUID, 0xB0);
    a.edit_text_field(X_BLOCK, A_RECORD, "f", "a", 200);
    b.edit_text_field(X_BLOCK, B_RECORD, "f", "b", 200);
    let shared = reconcile(&b, Some(&a), X_BLOCK);
    let own = sync_helpers::block_file_path(shared.folder(), &X_BLOCK);
    let sibling = own.with_file_name(format!(
        "{}.sync-conflict-from-device-{:02x}",
        own.file_name().expect("name").to_string_lossy(),
        A_UUID[0]
    ));
    let mut bytes = std::fs::read(&sibling).expect("read sibling");
    *bytes.last_mut().expect("non-empty") ^= 0x01;
    std::fs::write(&sibling, bytes).expect("corrupt sibling");

    let (identity, bundle, plan) = bundle_as(&baseline, shared.folder(), &a, MERGE_MS);
    let want = UnusableFile {
        path: sibling,
        cause: UnusableCause::BadSignature,
    };
    assert_eq!(bundle.unusable_files.get(&X_BLOCK), Some(&want));
    assert!(plan.diverging_blocks.contains(&X_BLOCK), "refused later");

    let (draft, logged) = captured_first_unusable(|| {
        prepare_merge(shared.folder(), &identity, &bundle, &plan, a.device_uuid())
    });
    assert!(matches!(
        draft,
        Err(SyncError::BlockCopyUnavailable { block_uuid }) if block_uuid == X_BLOCK
    ));
    assert_eq!(logged, vec![want.to_string()]);
}

/// The trashed version arrives as a conflict-copy sibling of X: the trash
/// path was missing and X's own file is another version, both rejected
/// before the sibling matched. Nothing was refused, so nothing is recorded.
#[test]
fn a_trashed_search_that_finds_its_file_records_nothing() {
    let (baseline, a, _b, shared) = trash_collision();
    let (_, before, _) = bundle_as(&baseline, shared.folder(), &a, MERGE_MS);
    assert!(
        before.unusable_files.contains_key(&X_BLOCK),
        "control: the missing trash path is recorded while nothing matches"
    );

    let trashed = std::fs::read_dir(a.folder().join("trash"))
        .expect("A's trash")
        .next()
        .expect("one trashed file")
        .expect("entry")
        .path();
    let own = sync_helpers::block_file_path(shared.folder(), &X_BLOCK);
    let sibling = own.with_file_name(format!(
        "{}.sync-conflict-trashed",
        own.file_name().expect("name").to_string_lossy()
    ));
    std::fs::copy(trashed, sibling).expect("place trashed version as a sibling");

    let (_, bundle, _) = bundle_as(&baseline, shared.folder(), &a, MERGE_MS);
    assert!(bundle.trashed_envelopes.contains_key(&X_BLOCK), "found");
    assert_eq!(bundle.unusable_files.get(&X_BLOCK), None);
}
