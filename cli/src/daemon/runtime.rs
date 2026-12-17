//! The daemon event loop ([`run`]) and its pure deadline helper.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::DaemonConfig;
use crate::watcher::debounce::step as debounce_step;
use crate::watcher::WatcherEvent;

/// Run the daemon loop.
///
/// `poll` is the event source — typically `|t| watcher.poll(t)` for
/// a [`NotifyWatcher`](crate::watcher::notify_driver::NotifyWatcher). It
/// MUST block up to its `Duration` argument then return either a
/// `WatcherEvent` or `None` (timeout).
///
/// `on_sync` is invoked exactly once per fired sync (post-debounce or
/// post-periodic-poll). The production callsite passes a closure that
/// calls [`run_one`](crate::pipeline::run_one) + handles its result;
/// tests pass a counter-bump.
///
/// The function returns when:
/// - `config.shutdown_flag` becomes `true`, or
/// - `poll` returns `Some(WatcherEvent::ShutdownRequested)`.
///
/// Pipeline-level errors are the caller's responsibility (the
/// closure logs + continues per spec; this function never sees a
/// [`SyncError`](secretary_core::sync::SyncError) directly).
pub fn run<P, S>(config: DaemonConfig, mut poll: P, mut on_sync: S)
where
    P: FnMut(Duration) -> Option<WatcherEvent>,
    S: FnMut(),
{
    let mut debounce_pending: Option<Instant> = None;
    let mut last_poll_at = Instant::now();

    loop {
        if config.shutdown_flag.load(Ordering::SeqCst) {
            tracing::debug!("daemon shutdown_flag set; exiting loop");
            return;
        }

        let now = Instant::now();

        // (1) Trailing-edge debounce: window has elapsed uninterrupted
        //     since the last event → fire sync.
        if let Some(pending_since) = debounce_pending {
            if now.duration_since(pending_since) >= config.debounce {
                debounce_pending = None;
                on_sync();
                continue;
            }
        }

        // (2) Periodic safety-net poll due → fire sync regardless of
        //     event activity.
        if let Some(poll_interval) = config.poll_interval {
            if now.duration_since(last_poll_at) >= poll_interval {
                last_poll_at = now;
                on_sync();
                continue;
            }
        }

        // (3) Block on the next event up to whichever deadline comes
        //     first (debounce expiry, next periodic poll, or the
        //     shutdown polling interval).
        let wait = compute_wait(
            now,
            debounce_pending,
            config.debounce,
            config.poll_interval.map(|pi| (pi, last_poll_at)),
            config.shutdown_poll_interval,
        );

        match poll(wait) {
            Some(WatcherEvent::SyncCandidate) => {
                // `_decision` distinguishes Schedule vs Reschedule
                // for telemetry; here the only thing we need is the
                // updated `pending_since`.
                let (_decision, new_pending) =
                    debounce_step(Instant::now(), debounce_pending, config.debounce);
                debounce_pending = new_pending;
            }
            Some(WatcherEvent::ShutdownRequested) => {
                tracing::debug!("daemon received ShutdownRequested; exiting loop");
                return;
            }
            Some(WatcherEvent::PollTick) | None => {
                // PollTick is delivered by the synthetic test source
                // only — production never emits it (the periodic-poll
                // check at the top of the loop handles real
                // backups). None = timeout; loop back.
            }
        }
    }
}

/// Pure helper: smallest of (remaining debounce window, remaining
/// poll interval, shutdown poll interval).
///
/// Pulled out as a free function for the unit tests + for clarity.
/// Saturating arithmetic everywhere so an "already elapsed" deadline
/// yields `Duration::ZERO`, which makes `poll` return immediately on
/// the next call — the top-of-loop checks then fire the appropriate
/// sync.
#[must_use]
pub(super) fn compute_wait(
    now: Instant,
    debounce_pending: Option<Instant>,
    debounce_window: Duration,
    poll_state: Option<(Duration, Instant)>,
    shutdown_interval: Duration,
) -> Duration {
    let mut wait = shutdown_interval;
    if let Some(pending) = debounce_pending {
        let remaining = debounce_window.saturating_sub(now.duration_since(pending));
        if remaining < wait {
            wait = remaining;
        }
    }
    if let Some((interval, last)) = poll_state {
        let remaining = interval.saturating_sub(now.duration_since(last));
        if remaining < wait {
            wait = remaining;
        }
    }
    wait
}
