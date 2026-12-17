//! Production composition: the daemon loop wired to a real vault folder.

use std::path::Path;
use std::time::Duration;

use secretary_core::sync::{SyncError, SyncState};
use secretary_core::unlock::UnlockedIdentity;

use super::outcome::after_sync;
use super::runtime::run;
use super::DaemonConfig;
use crate::pipeline::run_one;
use crate::state;
use crate::veto::VetoUx;
use crate::watcher::notify_driver::NotifyWatcher;
use crate::watcher::ready::{wait_for_ready, RealClock};

/// Threshold of consecutive `wait_for_ready` → `Ok(false)` returns that
/// triggers a single operator-visible warn log. After this many
/// debounce-fired or periodic-fired cycles in a row where the folder
/// was still being modified, something external (another process,
/// stuck cloud sync agent) is likely the cause and the operator
/// should know — debug-level "skipping sync" lines would otherwise
/// stay invisible at default verbosity.
///
/// Pinned by the `note_not_ready_and_should_warn` unit test so the
/// fire-exactly-once-at-threshold semantic is durable.
pub const READY_NOT_READY_WARN_THRESHOLD: u32 = 5;

/// Production composition: start a [`NotifyWatcher`] against
/// `vault_folder`, then run the daemon loop with closures that bridge
/// to [`wait_for_ready`] + [`run_one`].
///
/// The loop's `on_sync` closure:
///
/// 1. Calls [`wait_for_ready`] against `vault_folder` to confirm the
///    folder's metadata has stopped changing across a `ready_window`
///    probe. The check is best-effort — a stat failure or partial
///    marker on the folder itself (impossible in practice) is logged
///    at debug and skipped, not fatal. After
///    [`READY_NOT_READY_WARN_THRESHOLD`] consecutive `Ok(false)`
///    returns a warn-level log fires once so operators notice when
///    something external is continuously modifying the folder and
///    starving the sync; the counter resets on the next `Ok(true)`.
/// 2. Calls [`run_one`] for one sync attempt, then calls
///    `after_sync` to log the outcome and persist state if it
///    advanced (#208). A save failure is logged and swallowed;
///    any pipeline [`SyncError`] is logged at warn level and the loop
///    continues per spec §"Daemon loop sketch".
///
/// # Errors
///
/// Returns [`SyncError`] only if [`NotifyWatcher::start`] fails (i.e.
/// the OS refused to set up the file-watch). All in-loop pipeline
/// errors are caught + logged + continued, never propagated.
///
/// This helper is the production seam; it is **not** independently
/// unit-tested because its only logic is the closure composition —
/// the integration test suite (Task 10) will exercise it end-to-end
/// against `golden_vault_001`. Each individual piece (`NotifyWatcher`,
/// `debounce_step`, `wait_for_ready`, `run_one`, `after_sync`) is
/// unit-tested on its own.
#[allow(clippy::too_many_arguments)] // production seam — all params are distinct, non-groupable
pub fn run_against_vault(
    vault_folder: &Path,
    identity: &UnlockedIdentity,
    state: &mut SyncState,
    veto_ux: &mut dyn VetoUx,
    state_dir: &Path,
    merging_device: [u8; 16],
    config: DaemonConfig,
    ready_window: Duration,
) -> Result<(), SyncError> {
    // Production should always use the default; flag accidental zeros
    // (would cause the loop to spin without ever blocking) at startup
    // rather than silently busy-loop in the watcher poll.
    debug_assert!(
        !config.shutdown_poll_interval.is_zero(),
        "DaemonConfig::shutdown_poll_interval must be > 0; use DEFAULT_SHUTDOWN_POLL_INTERVAL in production"
    );
    let watcher = NotifyWatcher::start(vault_folder).map_err(notify_start_to_sync_error)?;
    let clock = RealClock;
    let mut consecutive_not_ready: u32 = 0;
    run(
        config,
        |timeout| watcher.poll(timeout),
        || {
            match wait_for_ready(vault_folder, &clock, ready_window) {
                Ok(true) => {
                    consecutive_not_ready = 0;
                }
                Ok(false) => {
                    if note_not_ready_and_should_warn(
                        &mut consecutive_not_ready,
                        READY_NOT_READY_WARN_THRESHOLD,
                    ) {
                        tracing::warn!(
                            folder = %vault_folder.display(),
                            consecutive_skips = consecutive_not_ready,
                            "vault folder has not become size-stable across {} consecutive sync attempts; another process may be continuously modifying it",
                            READY_NOT_READY_WARN_THRESHOLD,
                        );
                    }
                    tracing::debug!("vault folder not size-stable; skipping sync");
                    return;
                }
                Err(e) => {
                    tracing::debug!("ready probe failed: {e}; skipping sync");
                    return;
                }
            }
            let result = run_one(
                vault_folder,
                identity,
                state,
                veto_ux,
                merging_device,
                now_ms(),
            );
            let mut save = |s: &SyncState| state::save(state_dir, s);
            after_sync(result, state, &mut save);
        },
    );
    Ok(())
}

/// Increments `consecutive` (saturating) and returns `true` exactly
/// when the new value equals `threshold` — i.e. on the
/// `threshold`-th consecutive `wait_for_ready → Ok(false)`. Subsequent
/// returns over the threshold do NOT re-fire (the warn was already
/// emitted; further iterations stay at debug level until the counter
/// resets).
///
/// Pure helper extracted from [`run_against_vault`]'s `on_sync`
/// closure so the fire-once-at-threshold semantic is unit-testable
/// without spinning up a real watcher + vault fixture.
#[must_use]
pub(super) fn note_not_ready_and_should_warn(consecutive: &mut u32, threshold: u32) -> bool {
    *consecutive = consecutive.saturating_add(1);
    *consecutive == threshold
}

/// Wall-clock milliseconds since the UNIX epoch, saturating on
/// overflow (the year 584,556,000 is not our problem).
pub(super) fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Map a [`notify::Error`] from [`NotifyWatcher::start`] into a
/// [`SyncError`] the daemon caller can surface through its existing
/// exit-code mapping.
pub(super) fn notify_start_to_sync_error(err: notify::Error) -> SyncError {
    SyncError::Vault(secretary_core::vault::VaultError::Io {
        context: "notify watcher start failed",
        source: std::io::Error::other(err.to_string()),
    })
}
