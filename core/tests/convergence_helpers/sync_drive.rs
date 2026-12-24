//! C.4 — merger + adopter sync drivers.
//!
//! These free functions wire the convergence harness's `Baseline` /
//! `Device` handles to the *real* `sync_once` / `prepare_merge` /
//! `commit_with_decisions` pipeline. They are the first end-to-end proof
//! that two real device edits, reconciled through a shared folder, drive
//! the production sync code to convergence.
//!
//! The correctness model (one user's vault on two of their devices,
//! sharing one identity but distinct `device_uuid`s):
//! - The **merger** = the conflict-copy device. Its remembered
//!   `SyncState` clock is its own post-edit manifest clock, which is
//!   *concurrent* with the canonical clock (each ticked a different
//!   device_uuid from the same empty baseline). So `sync_once` returns
//!   `ConcurrentDetected`; the merger then `prepare_merge` →
//!   `commit_with_decisions`.
//! - The **adopter** = the canonical device. After the merger commits,
//!   the merged LUB strictly dominates the adopter's remembered clock,
//!   so `sync_once` returns `AppliedAutomatically`.

use std::path::Path;

use secretary_core::sync::{
    commit_with_decisions, prepare_merge, sync_once, DiffPlan, DraftMerge, SyncError, SyncOutcome,
    SyncState, VaultBundle, VetoDecision,
};
use secretary_core::unlock::{open_with_password, UnlockedIdentity};

use crate::convergence_helpers::{Baseline, Device};

/// How the merger resolves any tombstone-vs-edit veto in `prepare_merge`.
#[derive(Clone, Copy, Debug)]
pub enum VetoPolicy {
    /// The scenario must produce zero vetoes; assert that and pass `[]`.
    NoVetoExpected,
    /// Keep every locally-live record over a peer tombstone.
    KeepLocal,
    /// Honour every peer tombstone.
    AcceptTombstone,
}

/// Unlock the baseline identity from its on-disk vault.toml + bundle.
/// Every device shares this one identity (same signing keys); the
/// `UnlockedIdentity` is what `sync_once` / `prepare_merge` consume.
fn unlocked_identity(baseline: &Baseline) -> UnlockedIdentity {
    let folder = baseline.folder();
    let vt = std::fs::read(folder.join("vault.toml")).expect("read vault.toml");
    let bundle = std::fs::read(folder.join("identity.bundle.enc")).expect("read bundle");
    open_with_password(&vt, &bundle, baseline.password()).expect("open_with_password")
}

fn vault_uuid(baseline: &Baseline) -> [u8; 16] {
    baseline.open_manifest().vault_uuid
}

/// Drive the merger device: its remembered state is its own post-edit
/// clock (concurrent with canonical), so `sync_once` returns
/// `ConcurrentDetected`; resolve per `policy` and commit. Returns the
/// post-commit `SyncState`.
pub fn sync_as_merger(
    baseline: &Baseline,
    shared: &Path,
    merger: &Device,
    policy: VetoPolicy,
    now_ms: u64,
) -> SyncState {
    let identity = unlocked_identity(baseline);
    let state =
        SyncState::new(vault_uuid(baseline), merger.manifest_clock()).expect("merger SyncState");
    match sync_once(shared, &identity, &state, now_ms).expect("merger sync_once") {
        SyncOutcome::ConcurrentDetected { bundle, plan, .. } => {
            let draft = prepare_merge(shared, &identity, &bundle, &plan, merger.device_uuid())
                .expect("prepare_merge");
            let decisions: Vec<VetoDecision> = match policy {
                VetoPolicy::NoVetoExpected => {
                    assert!(
                        draft.vetoes.is_empty(),
                        "scenario expected no vetoes, got {}",
                        draft.vetoes.len()
                    );
                    Vec::new()
                }
                VetoPolicy::KeepLocal => draft
                    .vetoes
                    .iter()
                    .map(|v| VetoDecision::KeepLocal {
                        record_id: v.record_id,
                    })
                    .collect(),
                VetoPolicy::AcceptTombstone => draft
                    .vetoes
                    .iter()
                    .map(|v| VetoDecision::AcceptTombstone {
                        record_id: v.record_id,
                    })
                    .collect(),
            };
            commit_with_decisions(shared, &identity, draft, decisions, now_ms)
                .expect("commit_with_decisions")
        }
        other => panic!("merger expected ConcurrentDetected, got {other:?}"),
    }
}

/// Drive the adopter device: the merged canonical LUB strictly dominates its
/// remembered (post-edit) clock, so `sync_once` **must** return
/// `AppliedAutomatically`. Any other outcome — including `NothingToDo` —
/// panics: a `NothingToDo` here would mean the fixture had no real divergence
/// and the quiescence check that follows would pass vacuously. Returns the
/// new `SyncState`.
pub fn sync_as_adopter(
    baseline: &Baseline,
    shared: &Path,
    adopter: &Device,
    now_ms: u64,
) -> SyncState {
    let identity = unlocked_identity(baseline);
    let state =
        SyncState::new(vault_uuid(baseline), adopter.manifest_clock()).expect("adopter SyncState");
    match sync_once(shared, &identity, &state, now_ms).expect("adopter sync_once") {
        SyncOutcome::AppliedAutomatically { new_state } => new_state,
        other => panic!("adopter expected AppliedAutomatically, got {other:?}"),
    }
}

/// Run `sync_once` (at `now_ms`) over `shared` as `merger`, returning the
/// ingest product so a test can inspect the bundle before `prepare_merge`.
pub fn bundle_as(
    baseline: &Baseline,
    shared: &Path,
    merger: &Device,
    now_ms: u64,
) -> (UnlockedIdentity, VaultBundle, DiffPlan) {
    let identity = open_with_password(
        &std::fs::read(shared.join("vault.toml")).expect("vault.toml"),
        &std::fs::read(shared.join("identity.bundle.enc")).expect("bundle"),
        baseline.password(),
    )
    .expect("unlock");
    let vault_uuid = baseline.open_manifest().vault_uuid;
    let state = SyncState::new(vault_uuid, merger.manifest_clock()).expect("state");
    let SyncOutcome::ConcurrentDetected { bundle, plan, .. } =
        sync_once(shared, &identity, &state, now_ms).expect("sync_once")
    else {
        panic!("expected ConcurrentDetected");
    };
    (identity, bundle, plan)
}

/// Run `sync_once` (at `now_ms`) and `prepare_merge` over `shared` as
/// `merger`, returning the draft unwrapped so a test can assert a refusal.
pub fn prepare_as(
    baseline: &Baseline,
    shared: &Path,
    merger: &Device,
    now_ms: u64,
) -> (UnlockedIdentity, Result<DraftMerge, SyncError>) {
    let (identity, bundle, plan) = bundle_as(baseline, shared, merger, now_ms);
    let draft = prepare_merge(shared, &identity, &bundle, &plan, merger.device_uuid());
    (identity, draft)
}

/// True iff re-running `sync_once` from `state` is a no-op (quiescence).
pub fn is_nothing_to_do(
    baseline: &Baseline,
    shared: &Path,
    state: &SyncState,
    now_ms: u64,
) -> bool {
    let identity = unlocked_identity(baseline);
    matches!(
        sync_once(shared, &identity, state, now_ms).expect("quiescence sync_once"),
        SyncOutcome::NothingToDo
    )
}

/// Adopter whose clock is empty (it never edited) — scenario 1.
pub fn sync_as_pure_adopter(baseline: &Baseline, shared: &Path, now_ms: u64) -> SyncState {
    let identity = unlocked_identity(baseline);
    let state = SyncState::empty(vault_uuid(baseline));
    match sync_once(shared, &identity, &state, now_ms).expect("pure adopter sync_once") {
        SyncOutcome::AppliedAutomatically { new_state } => new_state,
        other => panic!("pure adopter expected AppliedAutomatically, got {other:?}"),
    }
}
