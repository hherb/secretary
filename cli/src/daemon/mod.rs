//! `run` subcommand event loop. Composes the watcher submodule's pure
//! pieces ([`crate::watcher::debounce::step`], [`crate::watcher::notify_driver`]) +
//! the existing [`crate::pipeline::run_one`] into a single-threaded blocking
//! daemon.
//!
//! Spec: [`docs/superpowers/specs/2026-05-23-c2-headless-sync-cli-design.md`](../../docs/superpowers/specs/2026-05-23-c2-headless-sync-cli-design.md)
//! §"Daemon loop sketch".
//!
//! The loop is **pure orchestration** — it takes a `poll` closure as
//! the event source and an `on_sync` closure as the sync action. This
//! lets the unit tests drive the loop with a scripted event source +
//! a counter, while the production wire-up (see
//! [`run_against_vault`]) plugs in [`crate::watcher::notify_driver::NotifyWatcher`]
//! and a [`crate::pipeline::run_one`] call.
//!
//! ## Trailing-edge debounce
//!
//! The loop honours the trailing-edge debounce semantic that
//! [`crate::watcher::debounce`] documents: every fresh
//! [`crate::watcher::WatcherEvent::SyncCandidate`] *resets* the deadline. The
//! sync only fires once an entire debounce window has elapsed without
//! a new event. The previous design (see C.2 Task 7 plan §"Plan
//! deviation" in the handoff) used a blocking `std::thread::sleep` in
//! the match arm and effectively degraded to *leading-edge with burst
//! coalescing* — that contradicted the semantic Task 6's debounce
//! module + its 5 unit tests pin. The closure-shaped loop (`runtime`) uses
//! the `poll` timeout itself as the debounce timer, which is the
//! straightforward implementation of trailing-edge semantics.
//!
//! ## Layout
//!
//! - `runtime` — the loop itself ([`run`]) and its deadline helper.
//! - `outcome` — what one sync pass logs and persists ([`log_outcome`]).
//! - `vault` — the production wire-up ([`run_against_vault`]).

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

mod outcome;
mod runtime;
mod vault;

pub use outcome::log_outcome;
pub use runtime::run;
pub use vault::{run_against_vault, READY_NOT_READY_WARN_THRESHOLD};

/// Default upper bound on how long the loop blocks on `poll` without
/// checking the shutdown flag.
///
/// Production daemons leave this at the default. Tests override
/// [`DaemonConfig::shutdown_poll_interval`] with a shorter value so
/// flag-flip assertions don't add a full second to the test suite.
///
/// Picked at 1 s as a balance between operator-visible shutdown
/// latency (Ctrl-C should feel snappy) and per-iteration overhead
/// (no point spinning the loop every 10 ms in an idle daemon).
pub const DEFAULT_SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(1000);

/// Configuration knobs for the daemon loop.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Trailing-edge debounce window (typically `--debounce-ms`). A
    /// burst of [`WatcherEvent::SyncCandidate`](crate::watcher::WatcherEvent::SyncCandidate)
    /// within `debounce` of the previous one extends the deadline; the
    /// sync fires once `debounce` has elapsed uninterrupted.
    pub debounce: Duration,
    /// Optional periodic safety-net poll. `None` disables it.
    ///
    /// When `Some(d)`, the loop runs an unconditional sync every `d`
    /// regardless of whether `notify` has surfaced events — defends
    /// against backend gaps (FSEvents coalescing, inotify queue
    /// overflow) at a small cost in wasted attempts.
    pub poll_interval: Option<Duration>,
    /// Upper bound on how long the loop blocks on `poll` without
    /// re-checking [`Self::shutdown_flag`]. Production wires this to
    /// [`DEFAULT_SHUTDOWN_POLL_INTERVAL`]; tests use a smaller value to
    /// keep flag-flip assertions fast.
    pub shutdown_poll_interval: Duration,
    /// Cancellation flag set by the signal handler (SIGINT/SIGTERM,
    /// landing in Task 8). The loop polls this flag at most every
    /// [`Self::shutdown_poll_interval`].
    pub shutdown_flag: Arc<AtomicBool>,
}

#[cfg(test)]
mod tests;
