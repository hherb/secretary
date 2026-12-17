//! Operator-visible logging and state persistence for one sync pass's
//! result.

use secretary_core::sync::{SyncError, SyncState};
use secretary_core::vault::block::VectorClockEntry;

use crate::pipeline::RunOutcome;
use crate::state::StateError;

/// What (if anything) a successful [`RunOutcome`] should announce to the
/// operator. Pure classification — the caller maps it to a `tracing`
/// call. Kept separate from the emission so the decision is unit-testable
/// without a subscriber, and so `pipeline.rs` stays free of logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OutcomeLog {
    /// Manifest-rollback attack indicator (threat-model §3.1). Carries
    /// the two clocks an operator needs for forensics.
    RollbackRejected {
        disk: Vec<VectorClockEntry>,
        local: Vec<VectorClockEntry>,
    },
    /// `n > 0` tombstone vetoes were auto-resolved — a peer record
    /// deletion was overridden this pass.
    VetoesResolved(usize),
}

/// Classify an `Ok(RunOutcome)` into the operator-visible log event, if
/// any. The silent arms (`NothingToDo`, `AppliedAutomatically`,
/// `SilentMerge`, and `MergedAndCommitted { vetoes_resolved: 0 }`) return
/// `None`.
pub(super) fn outcome_log(outcome: &RunOutcome) -> Option<OutcomeLog> {
    match outcome {
        RunOutcome::RollbackRejected(ev) => Some(OutcomeLog::RollbackRejected {
            disk: ev.disk_vector_clock.clone(),
            local: ev.local_highest_seen.clone(),
        }),
        RunOutcome::MergedAndCommitted { vetoes_resolved } if *vetoes_resolved > 0 => {
            Some(OutcomeLog::VetoesResolved(*vetoes_resolved))
        }
        RunOutcome::NothingToDo
        | RunOutcome::AppliedAutomatically
        | RunOutcome::SilentMerge
        | RunOutcome::MergedAndCommitted { .. } => None,
    }
}

/// The manual recovery for a device whose saved baseline is ahead of a disk
/// that is genuinely current (#746; e.g. a pre-#730 build saved a merge clock
/// it never wrote): the apps offer it as a confirmed
/// "Reset and open"; the CLI owns its state dir, so it names the file. The
/// daemon holds its state in memory and saves it on exit, so a deletion while
/// it runs is undone: the process must be stopped first.
pub(crate) const ROLLBACK_REMEDY: &str = "Only if you restored this vault from a backup, or \
     are sure the copy on disk is current: stop secretary-sync, delete \
     <state-dir>/<vault-uuid-hex>.state.cbor, then start it again to accept the vault.";

/// Emit the operator-visible log line (if any) for a successful sync
/// outcome. The side-effecting edge over the pure `outcome_log`.
///
/// `pub` because both the daemon loop (`after_sync`) and the single-shot
/// `once` dispatch (`main::once_ok_exit_code`, #295) route their `Ok`
/// outcomes through it, so a `once` rollback/veto gets the same forensic
/// log line — disk-vs-local vector clocks, auto-resolved veto counts — the
/// daemon path emits, not just a bare exit code.
pub fn log_outcome(outcome: &RunOutcome) {
    match outcome_log(outcome) {
        Some(OutcomeLog::RollbackRejected { disk, local }) => tracing::warn!(
            disk_clock = ?disk,
            local_clock = ?local,
            "manifest rollback rejected (threat-model §3.1 attack indicator); daemon continues. \
             {ROLLBACK_REMEDY}",
        ),
        Some(OutcomeLog::VetoesResolved(n)) => tracing::warn!(
            vetoes_resolved = n,
            "auto-resolved {n} tombstone veto(es): a peer record deletion was overridden",
        ),
        None => {}
    }
}

/// Handle the result of one `run_one` pass: log the operator-visible
/// outcome (#207) and persist `state` (#208) whenever it advanced. `save`
/// is injected (not a direct `state::save` call) so the loop body is
/// unit-testable without a real watcher or filesystem. A save failure is
/// logged and swallowed — the in-memory clock has still advanced, and a
/// transient FS error must not kill a daemon that may run for weeks; the
/// next advancing pass retries the persist.
pub(super) fn after_sync(
    result: Result<RunOutcome, SyncError>,
    state: &SyncState,
    save: &mut dyn FnMut(&SyncState) -> Result<(), StateError>,
) {
    match result {
        Ok(outcome) => {
            log_outcome(&outcome);
            if outcome.advanced_state() {
                if let Err(e) = save(state) {
                    tracing::warn!("state persist after sync failed (continuing): {e}");
                }
            }
        }
        Err(e) => tracing::warn!("pipeline error (continuing): {e}"),
    }
}
