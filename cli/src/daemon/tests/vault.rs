//! Tests for `run_against_vault`'s pure helpers.

use secretary_core::sync::SyncError;

use crate::daemon::vault::{note_not_ready_and_should_warn, notify_start_to_sync_error, now_ms};

/// `now_ms` returns a plausible UNIX-epoch millisecond value —
/// must be ≥ 2024-01-01 in ms (1_700_000_000_000) and ≤ year-3000
/// upper bound. Sanity check that the helper isn't off by orders
/// of magnitude.
#[test]
fn now_ms_returns_plausible_unix_timestamp() {
    let ms = now_ms();
    // 2024-01-01 UTC in ms.
    const FLOOR_MS: u64 = 1_700_000_000_000;
    // Year 3000 in ms — wildly future, but rules out u64::MAX
    // saturation or seconds-vs-ms unit confusion.
    const CEILING_MS: u64 = 32_503_680_000_000;
    assert!(ms >= FLOOR_MS, "now_ms below floor: {ms}");
    assert!(ms <= CEILING_MS, "now_ms above ceiling: {ms}");
}

/// `note_not_ready_and_should_warn` fires `true` exactly once on
/// the threshold-th consecutive call and stays `false` afterwards
/// until the caller resets the counter. Pins the
/// fire-once-at-threshold semantic for the
/// [`READY_NOT_READY_WARN_THRESHOLD`](crate::daemon::READY_NOT_READY_WARN_THRESHOLD) policy.
#[test]
fn note_not_ready_fires_warn_exactly_once_at_threshold() {
    let mut counter: u32 = 0;
    let threshold: u32 = 3;
    assert!(!note_not_ready_and_should_warn(&mut counter, threshold));
    assert_eq!(counter, 1);
    assert!(!note_not_ready_and_should_warn(&mut counter, threshold));
    assert_eq!(counter, 2);
    assert!(
        note_not_ready_and_should_warn(&mut counter, threshold),
        "third call hits the threshold"
    );
    assert_eq!(counter, 3);
    assert!(
        !note_not_ready_and_should_warn(&mut counter, threshold),
        "fourth call is past the threshold and must NOT re-fire"
    );
    assert_eq!(counter, 4);
}

/// Resetting `counter` to 0 (as `run_against_vault` does on
/// `wait_for_ready → Ok(true)`) restores fire-at-threshold
/// behavior for the next streak. Pins that the warn would re-fire
/// after a transient stable period followed by another stuck
/// stretch — the operator should hear about each streak.
#[test]
fn note_not_ready_refires_after_counter_reset() {
    let mut counter: u32 = 0;
    let threshold: u32 = 2;
    let _ = note_not_ready_and_should_warn(&mut counter, threshold);
    assert!(note_not_ready_and_should_warn(&mut counter, threshold));
    // Folder became stable for one cycle.
    counter = 0;
    // Second streak — must fire again on its own threshold-th hit.
    assert!(!note_not_ready_and_should_warn(&mut counter, threshold));
    assert!(note_not_ready_and_should_warn(&mut counter, threshold));
}

/// `note_not_ready_and_should_warn` uses saturating arithmetic so
/// a pathological never-ending stuck stretch can't panic on
/// counter overflow. Caller can rely on counter staying at
/// `u32::MAX` indefinitely after reaching it.
#[test]
fn note_not_ready_saturates_at_u32_max() {
    let mut counter: u32 = u32::MAX;
    let _ = note_not_ready_and_should_warn(&mut counter, 1);
    assert_eq!(counter, u32::MAX);
}

/// `notify_start_to_sync_error` wraps a notify error in
/// `SyncError::Vault(VaultError::Io)` with the documented
/// context string. Pins the mapping so callers can rely on the
/// `context` value for log-grepping.
#[test]
fn notify_start_to_sync_error_maps_to_vault_io_with_context() {
    let notify_err = notify::Error::path_not_found();
    let err = notify_start_to_sync_error(notify_err);
    match err {
        SyncError::Vault(secretary_core::vault::VaultError::Io { context, .. }) => {
            assert_eq!(context, "notify watcher start failed");
        }
        other => panic!("expected SyncError::Vault(VaultError::Io {{..}}), got {other:?}"),
    }
}
