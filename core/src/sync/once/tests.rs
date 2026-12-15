//! Unit tests for the clock-only [`super::dispatch`] that [`super::sync_once`]
//! runs for its three I/O-free arms (#75). They live here, not in
//! `core/tests/`, so `dispatch` can stay private: an integration test would
//! need a `#[doc(hidden)] pub` hook, which any downstream crate could call.
//! The bundle-carrying `ConcurrentDetected` arm needs folder I/O and stays
//! covered end to end by `core/tests/sync.rs`.

use proptest::prelude::*;
use serde::Deserialize;

use super::dispatch;
use crate::sync::outcome::{RollbackEvidence, SyncOutcome};
use crate::sync::state::SyncState;
use crate::vault::block::VectorClockEntry;

fn entry(b: u8, c: u64) -> VectorClockEntry {
    VectorClockEntry {
        device_uuid: [b; 16],
        counter: c,
    }
}

#[test]
fn dispatch_equal_clocks_yields_nothing_to_do() {
    let state = SyncState::new([0x42; 16], vec![entry(1, 5)]).unwrap();
    let outcome = dispatch(&[entry(1, 5)], &state).unwrap();
    assert_eq!(outcome, SyncOutcome::NothingToDo);
}

#[test]
fn dispatch_disk_strictly_ahead_yields_applied_automatically() {
    let state = SyncState::new([0x42; 16], vec![entry(1, 5)]).unwrap();
    let outcome = dispatch(&[entry(1, 7)], &state).unwrap();
    match outcome {
        SyncOutcome::AppliedAutomatically { new_state } => {
            assert_eq!(new_state.vault_uuid, [0x42; 16]);
            assert_eq!(new_state.highest_vector_clock_seen, vec![entry(1, 7)]);
        }
        other => panic!("expected AppliedAutomatically, got {other:?}"),
    }
}

#[test]
fn dispatch_disk_strictly_behind_yields_rollback_rejected() {
    let state = SyncState::new([0x42; 16], vec![entry(1, 9)]).unwrap();
    let outcome = dispatch(&[entry(1, 5)], &state).unwrap();
    match outcome {
        SyncOutcome::RollbackRejected(RollbackEvidence {
            disk_vector_clock,
            local_highest_seen,
        }) => {
            assert_eq!(disk_vector_clock, vec![entry(1, 5)]);
            assert_eq!(local_highest_seen, vec![entry(1, 9)]);
        }
        other => panic!("expected RollbackRejected, got {other:?}"),
    }
}

#[test]
fn dispatch_concurrent_clocks_signals_none() {
    // `sync_once_concurrent_disk_yields_concurrent_detected` in
    // `core/tests/sync.rs` covers the bundle-carrying outcome this `None`
    // hands off to.
    let state = SyncState::new([0x42; 16], vec![entry(1, 5), entry(2, 3)]).unwrap();
    let outcome = dispatch(&[entry(1, 3), entry(2, 5)], &state);
    assert!(
        outcome.is_none(),
        "clock-only dispatch must return None on Concurrent, got {outcome:?}"
    );
}

#[test]
fn dispatch_empty_state_disk_present_yields_applied_automatically() {
    let state = SyncState::empty([0x42; 16]);
    let outcome = dispatch(&[entry(1, 5)], &state).unwrap();
    assert!(matches!(outcome, SyncOutcome::AppliedAutomatically { .. }));
}

#[test]
fn dispatch_both_empty_yields_nothing_to_do() {
    let state = SyncState::empty([0x42; 16]);
    let outcome = dispatch(&[], &state).unwrap();
    assert_eq!(outcome, SyncOutcome::NothingToDo);
}

fn entry_strategy() -> impl Strategy<Value = VectorClockEntry> {
    (any::<[u8; 16]>(), any::<u64>()).prop_map(|(device_uuid, counter)| VectorClockEntry {
        device_uuid,
        counter,
    })
}

/// Generates a canonical (sorted, deduped) vector clock — same
/// invariant SyncState enforces.
fn canonical_clock_strategy() -> impl Strategy<Value = Vec<VectorClockEntry>> {
    prop::collection::vec(entry_strategy(), 0..6).prop_map(|mut v| {
        v.sort_by_key(|e| e.device_uuid);
        v.dedup_by_key(|e| e.device_uuid);
        v
    })
}

proptest! {
    /// Dispatch is deterministic: calling it twice with identical inputs
    /// must yield identical outputs.
    #[test]
    fn prop_dispatch_idempotent_under_repeat(
        vault_uuid in any::<[u8; 16]>(),
        state_clock in canonical_clock_strategy(),
        disk_clock in canonical_clock_strategy(),
    ) {
        let state = SyncState::new(vault_uuid, state_clock).unwrap();
        let first = dispatch(&disk_clock, &state);
        let second = dispatch(&disk_clock, &state);
        prop_assert_eq!(first, second);
    }

    /// `AppliedAutomatically` produces a `new_state` that is a fixpoint:
    /// re-dispatching with the same `disk_clock` yields `NothingToDo`.
    ///
    /// Input construction guarantees `AppliedAutomatically` — disk strictly
    /// dominates state by appending a fresh device with a non-zero counter
    /// (the fresh device is constructed to be distinct from all state
    /// entries). Without this construction, naive random `(state, disk)`
    /// pairs over the 128-bit device-uuid space would mostly be
    /// concurrent, and the property would silently no-op for 3 of 4
    /// outcomes — diluting its value as evidence of the fixpoint.
    #[test]
    fn prop_applied_then_nothing_to_do(
        vault_uuid in any::<[u8; 16]>(),
        state_clock in canonical_clock_strategy(),
        seed_device in any::<[u8; 16]>(),
        new_counter in 1u64..u64::MAX,
    ) {
        // Find a device that isn't already in state. Worst case loops 256
        // times (state has ≤ 6 entries, so collisions are rare on a 128-bit
        // space and the high-byte bump exhausts the namespace deterministically).
        let mut fresh_device = seed_device;
        let mut bumps = 0u32;
        while state_clock.iter().any(|e| e.device_uuid == fresh_device) {
            fresh_device[0] = fresh_device[0].wrapping_add(1);
            bumps += 1;
            prop_assert!(bumps < 256, "could not find a fresh device uuid");
        }

        let mut disk_clock = state_clock.clone();
        disk_clock.push(VectorClockEntry { device_uuid: fresh_device, counter: new_counter });
        disk_clock.sort_by_key(|e| e.device_uuid);

        let state = SyncState::new(vault_uuid, state_clock).unwrap();
        let new_state = match dispatch(&disk_clock, &state)
            .expect("constructed input must yield Some(AppliedAutomatically)")
        {
            SyncOutcome::AppliedAutomatically { new_state } => new_state,
            other => {
                prop_assert!(
                    false,
                    "constructed input must yield AppliedAutomatically, got {:?}",
                    other,
                );
                unreachable!()
            }
        };
        let second = dispatch(&disk_clock, &new_state)
            .expect("re-dispatch on fixpoint must yield Some(NothingToDo)");
        prop_assert_eq!(second, SyncOutcome::NothingToDo);
    }

    /// Branch coverage is disjoint: exactly one of the four variants
    /// is returned, no panics, no overlaps.
    #[test]
    fn prop_branches_disjoint_and_total(
        vault_uuid in any::<[u8; 16]>(),
        state_clock in canonical_clock_strategy(),
        disk_clock in canonical_clock_strategy(),
    ) {
        let state = SyncState::new(vault_uuid, state_clock).unwrap();
        // Pattern coverage on the inner outcome — any future variant
        // addition compile-errors here.
        let _classified: u8 = match dispatch(&disk_clock, &state) {
            None => 2, // signals Concurrent → bundle-carrying outcome
            Some(SyncOutcome::NothingToDo) => 0,
            Some(SyncOutcome::AppliedAutomatically { .. }) => 1,
            Some(SyncOutcome::ConcurrentDetected { .. }) => 2,
            Some(SyncOutcome::RollbackRejected(RollbackEvidence { .. })) => 3,
        };
    }
}

/// The `clock_dispatch` family of `core/tests/data/sync_kat.json`. Every
/// other family needs vault fixtures and is replayed by
/// `core/tests/sync_kat.rs`, which skips this one.
#[derive(Deserialize)]
struct ClockDispatchVector {
    name: String,
    state_vault_uuid: String,
    state_highest_vector_clock: Vec<EntryJson>,
    disk_vector_clock: Vec<EntryJson>,
    expected_outcome: String,
    #[serde(default)]
    expected_new_state_clock: Option<Vec<EntryJson>>,
}

#[derive(Deserialize)]
struct EntryJson {
    device_uuid: String,
    counter: u64,
}

fn uuid_from_hex(s: &str) -> [u8; 16] {
    assert_eq!(s.len(), 32, "uuid hex must be 32 chars: {s}");
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn clock_from_json(js: &[EntryJson]) -> Vec<VectorClockEntry> {
    js.iter()
        .map(|e| VectorClockEntry {
            device_uuid: uuid_from_hex(&e.device_uuid),
            counter: e.counter,
        })
        .collect()
}

fn replay_clock_dispatch(v: &ClockDispatchVector) {
    let name = &v.name;
    let state = SyncState::new(
        uuid_from_hex(&v.state_vault_uuid),
        clock_from_json(&v.state_highest_vector_clock),
    )
    .unwrap_or_else(|e| panic!("vector {name} state invalid: {e}"));
    let outcome = dispatch(&clock_from_json(&v.disk_vector_clock), &state);

    match (v.expected_outcome.as_str(), outcome) {
        ("ConcurrentDetected", None) => {}
        ("NothingToDo", Some(SyncOutcome::NothingToDo)) => {}
        ("AppliedAutomatically", Some(SyncOutcome::AppliedAutomatically { new_state })) => {
            let expected = clock_from_json(
                v.expected_new_state_clock
                    .as_ref()
                    .expect("AppliedAutomatically vector must carry expected_new_state_clock"),
            );
            assert_eq!(
                new_state.highest_vector_clock_seen, expected,
                "vector {name} new_state clock mismatch",
            );
        }
        ("RollbackRejected", Some(SyncOutcome::RollbackRejected(_))) => {}
        (expected, actual) => panic!("vector {name} expected {expected} got {actual:?}"),
    }
}

#[test]
fn replay_sync_kat_clock_dispatch_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/sync_kat.json");
    let kat: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let vectors: Vec<ClockDispatchVector> = kat["vectors"]
        .as_array()
        .expect("sync_kat.json must carry a `vectors` array")
        .iter()
        .filter(|v| v["vector_type"] == "clock_dispatch")
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect();
    // A family that silently vanished from the fixture would pass vacuously.
    assert_eq!(vectors.len(), 9, "clock_dispatch vector count changed");
    for v in &vectors {
        replay_clock_dispatch(v);
    }
}
