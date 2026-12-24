//! Daemon-loop unit tests.
//!
//! Each test composes:
//! - a [`ScriptedPoller`] (drives the loop with a fixed sequence
//!   of `Option<WatcherEvent>` values; sleeps the timeout when the
//!   scripted slot is `None`, so the daemon's debounce / periodic
//!   poll deadlines elapse against real wall-clock time);
//! - a [`SyncCounter`] (records how many times the loop fired
//!   `on_sync`).
//!
//! The wall-clock constants below are larger than the loop strictly
//! needs (#123): a burst collapses only if no scheduling stall between
//! two back-to-back loop iterations reaches the debounce window, and on
//! a loaded shared CI runner a 50 ms stall is plausible. The cost is
//! that one test is now bounded at ~1.2 s instead of ~0.4 s; the tests
//! run in parallel, so the file still finished in ~0.6 s locally
//! (2026-12-17). Do not loosen the assertions instead: that would
//! weaken the trailing-edge debounce contract they pin.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::daemon::runtime::{compute_wait, run};
use crate::daemon::{DaemonConfig, DEFAULT_SHUTDOWN_POLL_INTERVAL};
use crate::watcher::WatcherEvent;

/// Debounce window for the tests that drive [`run`] against real
/// wall-clock time. Far larger than typical iteration overhead
/// (sub-ms), so only a stall of 200 ms or more under CI load could let
/// the window elapse between two scripted events (#123).
const TEST_DEBOUNCE: Duration = Duration::from_millis(200);

/// Short periodic-poll interval for the periodic-poll test.
/// Picked at 2× `TEST_DEBOUNCE` so the test scenario reads
/// cleanly: one debounce window of "did nothing" then one poll
/// fire.
const TEST_POLL_INTERVAL: Duration = Duration::from_millis(400);

/// Short shutdown-poll interval for tests. Keeps
/// [`run_exits_when_shutdown_flag_flips_mid_loop`] under ~1.2 s
/// instead of paying [`DEFAULT_SHUTDOWN_POLL_INTERVAL`] (1 s) per
/// iteration. Deliberately set ≥ [`TEST_POLL_INTERVAL`] so the
/// shutdown interval never fragments a scripted `None` slot that
/// is meant to elapse the full periodic-poll interval — see the
/// scripting model in [`ScriptedPoller`].
const TEST_SHUTDOWN_INTERVAL: Duration = Duration::from_millis(600);

/// Debounce window and poll interval for the pure [`compute_wait`]
/// tests. Those pass `now` in and never sleep, so jitter cannot reach
/// them; they keep their own values because their hand-computed
/// expectations would otherwise depend on the wall-clock constants
/// above.
const PURE_DEBOUNCE: Duration = Duration::from_millis(50);
const PURE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Sentinel that ends scripts in tests. The poller exhausting
/// its script returns this so the loop exits deterministically.
const SCRIPT_END: WatcherEvent = WatcherEvent::ShutdownRequested;

/// Scripted event source. Each call to [`Self::poll`] pops the
/// next slot from `script`:
///
/// - `Some(event)` → return immediately (no sleep).
/// - `None` → sleep the supplied `timeout` then return `None`,
///   which is how the daemon's deadline-based debounce / periodic
///   poll actually fire (the next loop iteration sees the
///   wall-clock has advanced past the deadline).
///
/// Once exhausted, the poller emits [`SCRIPT_END`] forever so the
/// daemon loop exits cleanly without the test needing to set the
/// shutdown flag.
struct ScriptedPoller {
    script: VecDeque<Option<WatcherEvent>>,
}

impl ScriptedPoller {
    fn new(script: impl IntoIterator<Item = Option<WatcherEvent>>) -> Self {
        Self {
            script: script.into_iter().collect(),
        }
    }

    fn poll(&mut self, timeout: Duration) -> Option<WatcherEvent> {
        match self.script.pop_front() {
            Some(Some(event)) => Some(event),
            Some(None) => {
                std::thread::sleep(timeout);
                None
            }
            None => Some(SCRIPT_END),
        }
    }
}

/// Records each `on_sync` invocation; the tests assert on its
/// final `count`.
struct SyncCounter {
    count: u32,
}

impl SyncCounter {
    fn new() -> Self {
        Self { count: 0 }
    }

    fn record(&mut self) {
        self.count += 1;
    }
}

/// Build a default test config with the given debounce window,
/// no periodic poll, a fresh shutdown_flag, and the short
/// [`TEST_SHUTDOWN_INTERVAL`].
fn test_config(debounce: Duration) -> DaemonConfig {
    DaemonConfig {
        debounce,
        poll_interval: None,
        shutdown_poll_interval: TEST_SHUTDOWN_INTERVAL,
        shutdown_flag: Arc::new(AtomicBool::new(false)),
    }
}

/// `compute_wait` with no debounce + no poll returns the shutdown
/// interval verbatim — the loop should fall back to the slowest
/// safe deadline when nothing tighter applies.
#[test]
fn compute_wait_returns_shutdown_interval_with_no_constraints() {
    let now = Instant::now();
    let wait = compute_wait(
        now,
        None,
        PURE_DEBOUNCE,
        None,
        DEFAULT_SHUTDOWN_POLL_INTERVAL,
    );
    assert_eq!(wait, DEFAULT_SHUTDOWN_POLL_INTERVAL);
}

/// `compute_wait` caps at the remaining debounce window when a
/// debounce timer is pending and its deadline is closer than the
/// shutdown interval.
#[test]
fn compute_wait_caps_at_remaining_debounce_window() {
    let now = Instant::now();
    // pending started 20ms ago, window is 50ms → 30ms remaining.
    let pending = now - Duration::from_millis(20);
    let wait = compute_wait(
        now,
        Some(pending),
        PURE_DEBOUNCE,
        None,
        DEFAULT_SHUTDOWN_POLL_INTERVAL,
    );
    // Allow a small tolerance for clock granularity.
    assert!(
        wait <= Duration::from_millis(30) && wait >= Duration::from_millis(29),
        "expected ~30ms remaining, got {wait:?}"
    );
}

/// `compute_wait` returns `Duration::ZERO` when the debounce
/// window has already elapsed. The top-of-loop check will then
/// fire `on_sync` on the next iteration, but we want `poll` not
/// to block in the meantime.
#[test]
fn compute_wait_returns_zero_when_debounce_elapsed() {
    let now = Instant::now();
    // pending started 100ms ago, window is 50ms → elapsed.
    let pending = now - Duration::from_millis(100);
    let wait = compute_wait(
        now,
        Some(pending),
        PURE_DEBOUNCE,
        None,
        DEFAULT_SHUTDOWN_POLL_INTERVAL,
    );
    assert_eq!(wait, Duration::ZERO);
}

/// `compute_wait` caps at the remaining poll interval when a
/// periodic poll is configured and closer than the shutdown
/// interval.
#[test]
fn compute_wait_caps_at_remaining_poll_interval() {
    let now = Instant::now();
    // last poll 40ms ago, interval is 100ms → 60ms remaining.
    let last_poll = now - Duration::from_millis(40);
    let wait = compute_wait(
        now,
        None,
        PURE_DEBOUNCE,
        Some((PURE_POLL_INTERVAL, last_poll)),
        DEFAULT_SHUTDOWN_POLL_INTERVAL,
    );
    assert!(
        wait <= Duration::from_millis(60) && wait >= Duration::from_millis(59),
        "expected ~60ms remaining, got {wait:?}"
    );
}

/// `compute_wait` picks the smallest deadline among all sources —
/// here debounce remaining (10ms) beats poll remaining (50ms) and
/// shutdown_interval (1000ms).
#[test]
fn compute_wait_picks_smallest_constraint() {
    let now = Instant::now();
    let pending = now - Duration::from_millis(40); // 10ms remaining
    let last_poll = now - Duration::from_millis(50); // 50ms remaining
    let wait = compute_wait(
        now,
        Some(pending),
        PURE_DEBOUNCE,
        Some((PURE_POLL_INTERVAL, last_poll)),
        DEFAULT_SHUTDOWN_POLL_INTERVAL,
    );
    assert!(
        wait <= Duration::from_millis(10) && wait >= Duration::from_millis(9),
        "expected ~10ms (debounce remaining), got {wait:?}"
    );
}

/// A pre-set shutdown_flag causes [`run`] to exit on the very
/// first iteration without ever calling `poll` or `on_sync`.
#[test]
fn run_exits_immediately_when_shutdown_flag_already_set() {
    let flag = Arc::new(AtomicBool::new(true));
    let mut counter = SyncCounter::new();
    let mut poller = ScriptedPoller::new([Some(WatcherEvent::SyncCandidate)]);
    let config = DaemonConfig {
        debounce: TEST_DEBOUNCE,
        poll_interval: None,
        shutdown_poll_interval: TEST_SHUTDOWN_INTERVAL,
        shutdown_flag: flag,
    };
    run(config, |t| poller.poll(t), || counter.record());
    assert_eq!(counter.count, 0);
}

/// Mid-loop: a `ShutdownRequested` event causes [`run`] to exit
/// without firing the sync that the SyncCandidate before it had
/// queued. (Test models the case where shutdown beats the
/// debounce window.)
#[test]
fn run_exits_on_shutdown_event_before_window_expires() {
    let mut counter = SyncCounter::new();
    let mut poller = ScriptedPoller::new([
        Some(WatcherEvent::SyncCandidate),
        Some(WatcherEvent::ShutdownRequested),
    ]);
    let config = test_config(TEST_DEBOUNCE);
    run(config, |t| poller.poll(t), || counter.record());
    assert_eq!(counter.count, 0, "shutdown beat the debounce window");
}

/// A single SyncCandidate followed by a None (which makes the
/// poller sleep the debounce window) → exactly one sync fires
/// once the window elapses uninterrupted.
#[test]
fn run_fires_one_sync_after_single_event_when_window_elapses() {
    let mut counter = SyncCounter::new();
    let mut poller = ScriptedPoller::new([
        Some(WatcherEvent::SyncCandidate),
        None, // sleeps `wait` (~ debounce window) — daemon then fires
    ]);
    let config = test_config(TEST_DEBOUNCE);
    run(config, |t| poller.poll(t), || counter.record());
    assert_eq!(counter.count, 1);
}

/// A burst of three SyncCandidates (delivered back-to-back, all
/// within one debounce window) followed by a None must collapse
/// into a single sync. Trailing-edge semantic: each event extends
/// the window; the window only fires after a full uninterrupted
/// quiet stretch.
#[test]
fn run_collapses_burst_into_single_sync() {
    let mut counter = SyncCounter::new();
    let mut poller = ScriptedPoller::new([
        Some(WatcherEvent::SyncCandidate),
        Some(WatcherEvent::SyncCandidate),
        Some(WatcherEvent::SyncCandidate),
        None,
    ]);
    let config = test_config(TEST_DEBOUNCE);
    run(config, |t| poller.poll(t), || counter.record());
    assert_eq!(counter.count, 1, "burst must collapse into one sync");
}

/// Two bursts separated by a None (which makes the poller sleep
/// the full debounce window between them, so the first burst
/// fires before the second starts) → exactly two syncs.
#[test]
fn run_separate_bursts_fire_separate_syncs() {
    let mut counter = SyncCounter::new();
    let mut poller = ScriptedPoller::new([
        Some(WatcherEvent::SyncCandidate),
        None, // sleep debounce, fire sync #1
        Some(WatcherEvent::SyncCandidate),
        None, // sleep debounce, fire sync #2
    ]);
    let config = test_config(TEST_DEBOUNCE);
    run(config, |t| poller.poll(t), || counter.record());
    assert_eq!(counter.count, 2);
}

/// Periodic-poll-only: no events ever delivered, but a periodic
/// poll interval is configured. After the interval elapses the
/// safety-net poll fires `on_sync`. Pins the periodic-poll path
/// independent of the debounce path.
#[test]
fn run_fires_periodic_poll_when_interval_elapses_without_events() {
    let mut counter = SyncCounter::new();
    // One None to advance wall-clock past the poll interval, then
    // SCRIPT_END terminates the loop. The None's sleep is bounded
    // by `compute_wait`, which here returns at most
    // TEST_POLL_INTERVAL (since shutdown_interval is larger).
    let mut poller = ScriptedPoller::new([None]);
    let config = DaemonConfig {
        debounce: TEST_DEBOUNCE,
        poll_interval: Some(TEST_POLL_INTERVAL),
        shutdown_poll_interval: TEST_SHUTDOWN_INTERVAL,
        shutdown_flag: Arc::new(AtomicBool::new(false)),
    };
    run(config, |t| poller.poll(t), || counter.record());
    assert_eq!(counter.count, 1, "periodic poll must fire once");
}

/// Setting the shutdown flag from a side-thread mid-loop causes
/// [`run`] to exit on its next iteration. Models the SIGINT path
/// (`crate::signal`) without depending on signal-hook.
#[test]
fn run_exits_when_shutdown_flag_flips_mid_loop() {
    let flag = Arc::new(AtomicBool::new(false));
    let flag_clone = flag.clone();
    let mut counter = SyncCounter::new();
    // Script is two Nones so the poller sleeps for two
    // TEST_SHUTDOWN_INTERVAL-bounded waits; the side thread flips
    // the flag during the first sleep. The loop catches it at the
    // top of the next iteration. Total wall-clock is bounded by
    // 2× TEST_SHUTDOWN_INTERVAL (≈1.2 s) — without the test
    // override this would be 2 s.
    let mut poller = ScriptedPoller::new([None, None]);
    let config = DaemonConfig {
        debounce: TEST_DEBOUNCE,
        poll_interval: None,
        shutdown_poll_interval: TEST_SHUTDOWN_INTERVAL,
        shutdown_flag: flag,
    };
    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        flag_clone.store(true, Ordering::SeqCst);
    });
    run(config, |t| poller.poll(t), || counter.record());
    handle.join().expect("flag-setter joined");
    assert_eq!(counter.count, 0);
}

/// A bare `PollTick` event is delivered (some test sources might
/// inject it) — the loop ignores it (handled via the periodic
/// poll check, not via the `poll` return). Pins that the variant
/// match doesn't accidentally trigger a sync.
#[test]
fn run_ignores_polltick_event_from_poll() {
    let mut counter = SyncCounter::new();
    let mut poller = ScriptedPoller::new([Some(WatcherEvent::PollTick)]);
    let config = test_config(TEST_DEBOUNCE);
    run(config, |t| poller.poll(t), || counter.record());
    assert_eq!(counter.count, 0);
}
