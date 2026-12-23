//! Integration tests for C.1.1b Task 13 — the four veto-handling
//! commit paths (`KeepLocal`, `AcceptTombstone`, `MissingVetoDecision`,
//! `UnknownVetoDecision`). All four share the per-block-divergent
//! fixture [`sync_helpers::fresh_vault_two_concurrent_blocks`] (Task
//! 13a): canonical block holds record `[0xAA; 16]` LIVE at
//! `last_mod_ms = 100`; sibling block holds the same record TOMBSTONED
//! at `tombstoned_at_ms = 200`. The per-record veto pass in
//! `prepare_merge::tombstone_veto_set` emits one
//! `RecordTombstoneVeto { record_id: [0xAA; 16], … }`; downstream tests
//! cover all four bijection / decision combinations.
//!
//! This file is separate from `core/tests/sync_merge.rs` because each
//! `tests/*.rs` is its own test binary, and `sync_merge.rs` already
//! sits at ~500 LOC after Task 12. New per-veto tests live here so the
//! veto concern is in one file. Its fixtures live in
//! `sync_merge_vetoes_helpers/` (#836), which keeps this binary under the
//! 500-line split threshold.

use secretary_core::sync::{commit_with_decisions, VetoDecision};

mod fixtures;
mod sync_helpers;
mod sync_merge_vetoes_helpers;

use sync_merge_vetoes_helpers::{
    make_veto_fixture, read_canonical_block_records, CANONICAL_DEVICE_UUID, COMMIT_NOW_MS,
    DISK_TOMBSTONE_AT_MS, LOCAL_LAST_MOD_MS, SIBLING_DEVICE_UUID, VETO_RECORD_UUID,
};

/// Task 13.1 — `KeepLocal` rejects the peer's tombstone, the live local
/// record survives on disk.
///
/// Fixture: canonical block has record `[0xAA]` LIVE at `t = 100`;
/// sibling block has record `[0xAA]` TOMBSTONED at `t = 200`. The
/// per-record veto pass in `prepare_merge` emits one
/// `RecordTombstoneVeto { record_id: [0xAA; 16], … }` because the peer
/// tombstone is strictly later than the local last_mod. The caller
/// passes `VetoDecision::KeepLocal { record_id: [0xAA; 16] }` to
/// `commit_with_decisions`; `apply_decisions` restores the veto's
/// `local_state` over the merge's tombstoned record, the commit
/// re-encrypts the canonical block, and the new on-disk record set
/// holds the LIVE record (`tombstone == false`,
/// `last_mod_ms == 100`).
///
/// Asserts:
/// 1. `commit_with_decisions(...)` succeeds with the supplied decision.
/// 2. Post-commit, the canonical block decrypts to exactly one record:
///    the live record with `tombstone == false` and `last_mod_ms == 100`.
/// 3. The returned `SyncState.highest_vector_clock_seen` carries both
///    the canonical + sibling block devices' entries (manifest-level
///    clock fold).
#[test]
fn commit_with_decisions_keep_local_overrides_peer_tombstone() {
    let fx = make_veto_fixture();
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&fx.folder);

    let draft = fx.prepare_merge();
    assert_eq!(
        draft.vetoes.len(),
        1,
        "fixture must produce exactly one veto for the per-block-divergent record",
    );
    assert_eq!(
        draft.vetoes[0].record_id, VETO_RECORD_UUID,
        "veto must target the live record",
    );

    let new_state = commit_with_decisions(
        &fx.folder,
        &fx.identity,
        draft,
        vec![VetoDecision::KeepLocal {
            record_id: VETO_RECORD_UUID,
        }],
        COMMIT_NOW_MS,
    )
    .expect("commit_with_decisions");

    // Post-commit on-disk state: the canonical block holds the LIVE
    // record. The merge would have written the tombstoned record (per
    // `merge_block`'s tombstone-wins-by-clock semantics); `KeepLocal`
    // restored the veto's `local_state`, which `commit_with_decisions`
    // re-encrypted into the new canonical block.
    let records = read_canonical_block_records(&fx.folder, block_uuid);
    assert_eq!(
        records.len(),
        1,
        "post-commit block must contain exactly the kept record",
    );
    assert_eq!(records[0].record_uuid, VETO_RECORD_UUID);
    assert!(
        !records[0].tombstone,
        "KeepLocal must leave the record LIVE on disk",
    );
    assert_eq!(
        records[0].last_mod_ms, LOCAL_LAST_MOD_MS,
        "post-commit record must carry the local last_mod_ms (not the peer's tombstone clock)",
    );

    // Manifest-level clock fold: the returned SyncState carries both
    // manifest devices' entries (canonical_block_clock for device A and
    // sibling_block_clock for device B both flowed into the
    // manifest-level vector_clock via `post_merge_clock`).
    assert!(
        new_state
            .highest_vector_clock_seen
            .iter()
            .any(|e| e.device_uuid == CANONICAL_DEVICE_UUID && e.counter == 1),
        "new SyncState must include canonical-side device entry",
    );
    assert!(
        new_state
            .highest_vector_clock_seen
            .iter()
            .any(|e| e.device_uuid == SIBLING_DEVICE_UUID && e.counter == 1),
        "new SyncState must include sibling-side device entry",
    );
}

/// Task 13.2 — `AcceptTombstone` finalizes the peer's tombstone: the
/// merged tombstoned record is persisted unchanged.
///
/// Fixture is identical to Task 13.1's. The caller passes
/// `VetoDecision::AcceptTombstone { record_id: [0xAA; 16] }`;
/// `apply_decisions` treats `AcceptTombstone` as a no-op (the merge
/// already wrote the tombstone into `merged_records` via
/// `merge_block`'s §11.3 tombstone-wins-by-clock rule), the commit
/// re-encrypts the canonical block, and the new on-disk record set
/// holds the TOMBSTONED record (`tombstone == true`,
/// `tombstoned_at_ms == 200`).
///
/// Asserts:
/// 1. `commit_with_decisions(...)` succeeds with the
///    `AcceptTombstone` decision.
/// 2. Post-commit, the canonical block decrypts to one record with
///    `tombstone == true` and `tombstoned_at_ms == 200` (the peer's
///    death clock).
/// 3. The merged record's `last_mod_ms` advances to the peer's
///    `tombstoned_at_ms` (per `merge_record`'s
///    `last_mod_ms = local.last_mod_ms.max(remote.last_mod_ms)`).
#[test]
fn commit_with_decisions_accept_tombstone_finalizes_peer_delete() {
    let fx = make_veto_fixture();
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&fx.folder);

    let draft = fx.prepare_merge();
    assert_eq!(
        draft.vetoes.len(),
        1,
        "fixture must produce exactly one veto for the per-block-divergent record",
    );

    commit_with_decisions(
        &fx.folder,
        &fx.identity,
        draft,
        vec![VetoDecision::AcceptTombstone {
            record_id: VETO_RECORD_UUID,
        }],
        COMMIT_NOW_MS,
    )
    .expect("commit_with_decisions");

    // Post-commit on-disk state: the canonical block now holds the
    // TOMBSTONED record. The merge wrote the death clock and
    // `AcceptTombstone` did not override it (no-op on the merged set).
    let records = read_canonical_block_records(&fx.folder, block_uuid);
    assert_eq!(
        records.len(),
        1,
        "post-commit block must contain exactly the tombstoned record (tombstones are kept-for-undelete per §6.3)",
    );
    assert_eq!(records[0].record_uuid, VETO_RECORD_UUID);
    assert!(
        records[0].tombstone,
        "AcceptTombstone must leave the record TOMBSTONED on disk",
    );
    assert_eq!(
        records[0].tombstoned_at_ms, DISK_TOMBSTONE_AT_MS,
        "post-commit record must carry the peer's tombstoned_at_ms (death clock)",
    );
    // §11.5 invariant: `tombstoned_at_ms == last_mod_ms` on tombstoned
    // records. `merge_record`'s `last_mod_ms = max(local, remote)` plus
    // the §11.3 staleness filter together enforce this — the assertion
    // pins the post-merge shape against an accidental drift.
    assert_eq!(
        records[0].last_mod_ms, DISK_TOMBSTONE_AT_MS,
        "tombstoned record must satisfy §11.5 invariant `tombstoned_at_ms == last_mod_ms`",
    );
}

/// Task 13.3 — Missing veto decision aborts the commit with a typed
/// error pointing at the un-adjudicated `record_id`.
///
/// Fixture is identical to Task 13.1's. The caller passes EMPTY
/// `decisions` even though `draft.vetoes` carries one veto. The
/// bijection check in `commit::apply_decisions` (see §"bijection
/// rules") sees `veto_ids - decision_ids = {[0xAA; 16]}` and returns
/// `SyncError::MissingVetoDecision { record_id: [0xAA; 16] }`. The
/// abort happens BEFORE any block re-encrypt or manifest rewrite.
///
/// Asserts:
/// 1. `commit_with_decisions(...)` returns
///    `Err(SyncError::MissingVetoDecision { record_id: [0xAA; 16] })`.
/// 2. The on-disk canonical block file is byte-identical to its
///    pre-commit state — the abort happens before any commit-side
///    write, so the fixture's block survives unchanged. (The
///    manifest is also pre-commit-identical, but the manifest's
///    no-write invariant is already covered by Task 12's
///    `commit_with_decisions_stale_manifest_hash_aborts_with_no_disk_writes`;
///    this test focuses on the block-side proof.)
#[test]
fn commit_with_decisions_missing_veto_decision_aborts_with_typed_error() {
    let fx = make_veto_fixture();
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&fx.folder);

    let draft = fx.prepare_merge();
    assert_eq!(
        draft.vetoes.len(),
        1,
        "fixture must produce exactly one veto for the per-block-divergent record",
    );

    // Snapshot the canonical block bytes BEFORE the (expected-to-abort)
    // commit so the no-disk-write post-condition can be proved.
    let block_path = sync_helpers::block_file_path(&fx.folder, &block_uuid);
    let block_bytes_before = std::fs::read(&block_path).expect("read canonical block pre-commit");

    let err = commit_with_decisions(&fx.folder, &fx.identity, draft, Vec::new(), COMMIT_NOW_MS)
        .expect_err(
            "commit_with_decisions must reject an empty decisions vec when vetoes are non-empty",
        );

    match err {
        secretary_core::sync::SyncError::MissingVetoDecision { record_id } => {
            assert_eq!(
                record_id, VETO_RECORD_UUID,
                "MissingVetoDecision must report the un-adjudicated record_id",
            );
        }
        other => panic!("expected SyncError::MissingVetoDecision, got {other:?}"),
    }

    // Post-condition: the canonical block file is byte-identical to its
    // pre-commit state. `apply_decisions` runs at commit step 3 (BEFORE
    // step 5's per-block re-encrypt), so the typed error fires with
    // zero block writes happening downstream.
    let block_bytes_after = std::fs::read(&block_path).expect("read canonical block post-abort");
    assert_eq!(
        block_bytes_before, block_bytes_after,
        "MissingVetoDecision must abort with NO block writes; canonical block bytes changed",
    );
}

/// Task 13.4 — Unknown veto decision aborts the commit with a typed
/// error pointing at the stray decision's `record_id`.
///
/// Fixture is identical to Tasks 13.1-13.3. The caller passes one
/// matching decision (`KeepLocal { [0xAA; 16] }`) AND one stray
/// decision (`KeepLocal { [0xFF; 16] }`) whose `record_id` doesn't
/// match any veto. The bijection check sees
/// `decision_ids - veto_ids = {[0xFF; 16]}` and returns
/// `SyncError::UnknownVetoDecision { record_id: [0xFF; 16] }`.
///
/// Asserts:
/// 1. `commit_with_decisions(...)` returns
///    `Err(SyncError::UnknownVetoDecision { record_id: [0xFF; 16] })`.
/// 2. The on-disk canonical block file is byte-identical to its
///    pre-commit state (same no-disk-write rationale as Task 13.3).
///
/// The `[0xFF; 16]` stray UUID is chosen to be lexicographically
/// greater than the matching `[0xAA; 16]` veto so the
/// `BTreeSet::difference` order is unambiguous — if a future change
/// to the bijection check were to surface the smallest stray instead
/// of the only stray, this test's assertion (one-element diff) would
/// still pin the correct UUID.
#[test]
fn commit_with_decisions_unknown_veto_decision_aborts_with_typed_error() {
    let fx = make_veto_fixture();
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&fx.folder);

    let draft = fx.prepare_merge();
    assert_eq!(
        draft.vetoes.len(),
        1,
        "fixture must produce exactly one veto for the per-block-divergent record",
    );

    let block_path = sync_helpers::block_file_path(&fx.folder, &block_uuid);
    let block_bytes_before = std::fs::read(&block_path).expect("read canonical block pre-commit");

    let stray_record_id: [u8; 16] = [0xFF; 16];
    let err = commit_with_decisions(
        &fx.folder,
        &fx.identity,
        draft,
        vec![
            VetoDecision::KeepLocal {
                record_id: VETO_RECORD_UUID,
            },
            VetoDecision::KeepLocal {
                record_id: stray_record_id,
            },
        ],
        COMMIT_NOW_MS,
    )
    .expect_err("commit_with_decisions must reject a decision whose record_id is not in vetoes");

    match err {
        secretary_core::sync::SyncError::UnknownVetoDecision { record_id } => {
            assert_eq!(
                record_id, stray_record_id,
                "UnknownVetoDecision must report the stray decision's record_id",
            );
        }
        other => panic!("expected SyncError::UnknownVetoDecision, got {other:?}"),
    }

    let block_bytes_after = std::fs::read(&block_path).expect("read canonical block post-abort");
    assert_eq!(
        block_bytes_before, block_bytes_after,
        "UnknownVetoDecision must abort with NO block writes; canonical block bytes changed",
    );
}
