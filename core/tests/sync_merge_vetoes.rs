//! Integration tests for C.1.1b — the four veto-handling
//! commit paths (`KeepLocal`, `AcceptTombstone`, `MissingVetoDecision`,
//! `UnknownVetoDecision`). All share the per-block-divergent
//! fixture [`sync_helpers::fresh_vault_two_concurrent_blocks`]:
//! canonical block holds record `[0xAA; 16]` LIVE at
//! `last_mod_ms = 100`; sibling block holds the same record TOMBSTONED
//! at `last_mod_ms = 200`. The per-record veto pass in
//! `prepare_merge::tombstone_veto_set` emits one
//! `RecordTombstoneVeto { record_id: [0xAA; 16], … }`; downstream tests
//! cover all four bijection / decision combinations, and a fifth runs
//! `KeepLocal` against a tombstone whose `tombstoned_at_ms` disagrees
//! with its `last_mod_ms` (#1026).
//!
//! This file is separate from `core/tests/sync_merge.rs` because each
//! `tests/*.rs` is its own test binary, and `sync_merge.rs` already
//! sits at ~500 LOC. New per-veto tests live here so the
//! veto concern is in one file. Its fixtures live in
//! `sync_merge_vetoes_helpers/` (#836), which keeps this binary under the
//! 500-line split threshold.

use secretary_core::crypto::secret::SecretString;
use secretary_core::sync::{commit_with_decisions, VetoDecision};
use secretary_core::vault::conflict::merge_record;
use secretary_core::vault::RecordFieldValue;

mod fixtures;
mod sync_helpers;
mod sync_merge_vetoes_helpers;

use sync_merge_vetoes_helpers::{
    make_veto_fixture, make_veto_fixture_with, read_canonical_block_records, tombstoned_record,
    CANONICAL_DEVICE_UUID, COMMIT_NOW_MS, DISK_TOMBSTONE_AT_MS, LOCAL_FIELD_TEXT,
    SIBLING_DEVICE_UUID, VETO_RECORD_UUID,
};

/// `KeepLocal` rejects the peer's tombstone, the live local
/// record survives on disk.
///
/// Fixture: canonical block has record `[0xAA]` LIVE at `t = 100`;
/// sibling block has record `[0xAA]` TOMBSTONED at `t = 200`. The
/// per-record veto pass in `prepare_merge` emits one
/// `RecordTombstoneVeto { record_id: [0xAA; 16], … }` because the peer
/// tombstone is strictly later than the local last_mod. The caller
/// passes `VetoDecision::KeepLocal { record_id: [0xAA; 16] }` to
/// `commit_with_decisions`; `apply_decisions` resurrects the merge's
/// tombstoned record with the veto's `local_state`, the commit
/// re-encrypts the canonical block, and the new on-disk record set
/// holds the LIVE record, written at the commit's clock so that it
/// outlasts the tombstone (#1008).
///
/// Asserts:
/// 1. `commit_with_decisions(...)` succeeds with the supplied decision.
/// 2. Post-commit, the canonical block decrypts to exactly one record:
///    the live record with `tombstone == false`, written at
///    `COMMIT_NOW_MS` with the peer's death clock kept.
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
    // resurrected it with the veto's `local_state`, which
    // `commit_with_decisions` re-encrypted into the new canonical block.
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
        (records[0].last_mod_ms, records[0].tombstoned_at_ms),
        (COMMIT_NOW_MS, DISK_TOMBSTONE_AT_MS),
        "the keep is a live write at the commit's clock, after the peer's death clock",
    );
    let field = &records[0].fields["k"];
    assert_eq!(
        field.value,
        RecordFieldValue::Text(SecretString::from(LOCAL_FIELD_TEXT)),
        "the local content is what was kept",
    );
    assert_eq!(
        (field.last_mod, field.device_uuid),
        (COMMIT_NOW_MS, sync_helpers::TEST_MERGING_DEVICE),
        "a field the death clock covers is re-clocked by the merging device",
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

/// #1026: the veto reads the death clock the merge reads.
///
/// The peer's tombstone has `last_mod_ms = 200` but `tombstoned_at_ms = 50`,
/// before the local edit at 100. crypto-design §11.5 says the two are equal;
/// record decode does not check it, so an owner-signed record from a foreign
/// writer can hold this. The merge reads the death clock off `last_mod_ms`
/// and deletes the record, so the veto has to be offered, naming 200. A veto
/// that compared `tombstoned_at_ms` raised none, and the record was deleted
/// without asking.
///
/// The kept record then outlasts that tombstone in a later merge, in both
/// orders, with its content. The commit's clock (60) is past
/// `tombstoned_at_ms` and behind the death clock the merge reads, so a keep
/// clocked past the raw value only would lose that merge.
#[test]
fn a_tombstone_with_a_trailing_tombstoned_at_is_vetoed_and_a_keep_outlasts_it() {
    /// Before the local edit (`LOCAL_LAST_MOD_MS`, 100).
    const TRAILING_TOMBSTONED_AT_MS: u64 = 50;
    /// After `TRAILING_TOMBSTONED_AT_MS`, before `DISK_TOMBSTONE_AT_MS`.
    const COMMIT_BEHIND_DEATH_CLOCK_MS: u64 = 60;
    let mut peer_tombstone = tombstoned_record();
    peer_tombstone.tombstoned_at_ms = TRAILING_TOMBSTONED_AT_MS;
    let fx = make_veto_fixture_with(peer_tombstone.clone());
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&fx.folder);

    let draft = fx.prepare_merge();
    assert_eq!(draft.vetoes.len(), 1, "the merge deletes the record: ask");
    assert_eq!(draft.vetoes[0].record_id, VETO_RECORD_UUID);
    assert_eq!(draft.vetoes[0].disk_tombstone_at_ms, DISK_TOMBSTONE_AT_MS);

    commit_with_decisions(
        &fx.folder,
        &fx.identity,
        draft,
        vec![VetoDecision::KeepLocal {
            record_id: VETO_RECORD_UUID,
        }],
        COMMIT_BEHIND_DEATH_CLOCK_MS,
    )
    .expect("commit_with_decisions");

    let records = read_canonical_block_records(&fx.folder, block_uuid);
    assert_eq!(records.len(), 1);
    let kept = &records[0];
    assert!(
        !kept.tombstone,
        "KeepLocal must leave the record LIVE on disk"
    );
    assert_eq!(
        (kept.last_mod_ms, kept.tombstoned_at_ms),
        (DISK_TOMBSTONE_AT_MS + 1, DISK_TOMBSTONE_AT_MS),
        "written one past the death clock the merge reads, which it keeps"
    );
    for (l, r) in [(kept, &peer_tombstone), (&peer_tombstone, kept)] {
        let merged = merge_record(l, r).merged;
        assert!(!merged.tombstone, "the keep outlasts the tombstone");
        assert_eq!(
            merged.fields["k"].value,
            RecordFieldValue::Text(SecretString::from(LOCAL_FIELD_TEXT)),
        );
    }
}

/// `AcceptTombstone` finalizes the peer's tombstone: the
/// merged tombstoned record is persisted unchanged.
///
/// Fixture is the shared `make_veto_fixture()`. The caller passes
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

/// Missing veto decision aborts the commit with a typed
/// error pointing at the un-adjudicated `record_id`.
///
/// Fixture is the shared `make_veto_fixture()`. The caller passes EMPTY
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
///    no-write invariant is already covered by `sync_merge.rs`'s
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

/// Unknown veto decision aborts the commit with a typed
/// error pointing at the stray decision's `record_id`.
///
/// Fixture is the shared `make_veto_fixture()`. The caller passes one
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
///    pre-commit state (same no-disk-write rationale as the missing-decision test).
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
