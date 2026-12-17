//! Tests for `outcome_log` and `after_sync`.

use secretary_core::sync::{RollbackEvidence, SyncError, SyncState};

use crate::daemon::outcome::{after_sync, outcome_log, OutcomeLog};
use crate::pipeline::RunOutcome;
use crate::state::StateError;

#[test]
fn outcome_log_rollback_carries_clocks() {
    let ev = RollbackEvidence {
        disk_vector_clock: Vec::new(),
        local_highest_seen: Vec::new(),
    };
    let log = outcome_log(&RunOutcome::RollbackRejected(ev));
    assert!(matches!(log, Some(OutcomeLog::RollbackRejected { .. })));
}

#[test]
fn outcome_log_vetoes_only_when_nonzero() {
    assert_eq!(
        outcome_log(&RunOutcome::MergedAndCommitted { vetoes_resolved: 3 }),
        Some(OutcomeLog::VetoesResolved(3))
    );
    assert_eq!(
        outcome_log(&RunOutcome::MergedAndCommitted { vetoes_resolved: 0 }),
        None
    );
}

#[test]
fn outcome_log_silent_arms_are_none() {
    assert_eq!(outcome_log(&RunOutcome::NothingToDo), None);
    assert_eq!(outcome_log(&RunOutcome::AppliedAutomatically), None);
    assert_eq!(outcome_log(&RunOutcome::SilentMerge), None);
}

#[test]
fn after_sync_saves_on_advancing_arms() {
    let state = SyncState::empty([1; 16]);
    for outcome in [
        RunOutcome::AppliedAutomatically,
        RunOutcome::SilentMerge,
        RunOutcome::MergedAndCommitted { vetoes_resolved: 0 },
    ] {
        let mut saves = 0u32;
        let mut sink = |_: &SyncState| {
            saves += 1;
            Ok(())
        };
        after_sync(Ok(outcome), &state, &mut sink);
        assert_eq!(saves, 1);
    }
}

#[test]
fn after_sync_skips_save_on_non_advancing_arms() {
    let state = SyncState::empty([2; 16]);
    let ev = RollbackEvidence {
        disk_vector_clock: Vec::new(),
        local_highest_seen: Vec::new(),
    };
    for outcome in [RunOutcome::NothingToDo, RunOutcome::RollbackRejected(ev)] {
        let mut saves = 0u32;
        let mut sink = |_: &SyncState| {
            saves += 1;
            Ok(())
        };
        after_sync(Ok(outcome), &state, &mut sink);
        assert_eq!(saves, 0);
    }
}

/// `after_sync` swallows a save-sink failure on an advancing arm.
/// The in-memory clock still advanced; a transient FS error must not
/// propagate — the next advancing pass will retry the persist.
#[test]
fn after_sync_swallows_save_error() {
    let state = SyncState::empty([4; 16]);
    let mut sink_called = false;
    let mut sink = |_: &SyncState| {
        sink_called = true;
        Err(StateError::Io(std::io::Error::other("disk full")))
    };
    // AppliedAutomatically is an advancing arm — the sink is invoked
    // but its Err must be swallowed (after_sync returns (), not a panic).
    after_sync(Ok(RunOutcome::AppliedAutomatically), &state, &mut sink);
    assert!(sink_called, "sink must be invoked on an advancing arm");
    // No assertion needed for the return value: if after_sync propagated
    // the error it would not compile (returns ()), and if it panicked
    // the test would fail.
}

#[test]
fn after_sync_does_not_save_on_err() {
    let state = SyncState::empty([3; 16]);
    let mut saves = 0u32;
    let mut sink = |_: &SyncState| {
        saves += 1;
        Ok(())
    };
    let err = SyncError::Vault(secretary_core::vault::VaultError::Io {
        context: "test",
        source: std::io::Error::other("boom"),
    });
    after_sync(Err(err), &state, &mut sink);
    assert_eq!(saves, 0);
}
