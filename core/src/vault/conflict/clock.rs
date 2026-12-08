//! Vector-clock primitives: the four-valued relation, the join, and the
//! merging device's `+1` tick.

use std::collections::BTreeMap;

use super::super::block::VectorClockEntry;
use super::ConflictError;

/// The four-valued relation between two vector clocks.
///
/// Convention: the first argument to [`clock_relation`] is the "local"
/// clock; the second is the "incoming" clock (typically a remote replica
/// or a manifest under load). The variants are named from the perspective
/// of the **incoming** clock so callers reading manifest-load code
/// (`docs/vault-format.md` §4.3 + `docs/crypto-design.md` §10) can map
/// directly onto the rollback-resistance check:
///
/// - [`Equal`](Self::Equal) — accept (no state change).
/// - [`IncomingDominates`](Self::IncomingDominates) — accept and update
///   "highest seen".
/// - [`IncomingDominated`](Self::IncomingDominated) — reject as
///   rollback (or accept under explicit user override).
/// - [`Concurrent`](Self::Concurrent) — trigger merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockRelation {
    /// Both clocks are component-wise identical (same device set, same
    /// counters). Implies `merge_vector_clocks(a, b) == a == b`.
    Equal,
    /// `incoming` dominates `local`: every device's counter in
    /// `incoming` is ≥ the corresponding counter in `local` (treating
    /// absent device entries as `0`), and at least one is strictly
    /// greater. The incoming clock is "newer" than the local one in the
    /// happens-before partial order.
    IncomingDominates,
    /// `local` dominates `incoming` (mirror of [`IncomingDominates`](Self::IncomingDominates)).
    /// In a manifest-load context this is the rollback signal.
    IncomingDominated,
    /// Neither dominates the other: there exists a device where
    /// `local`'s counter is strictly greater than `incoming`'s, and
    /// another device where `incoming`'s is strictly greater than
    /// `local`'s. The two histories have diverged and a merge is
    /// required to make progress.
    Concurrent,
}

/// Compute the [`ClockRelation`] between two vector clocks.
///
/// Treats missing device entries as `0`: a device that appears in only
/// one of the two clocks contributes a `≥ / >` for that side.
///
/// Pure function: both inputs are borrowed; no allocation beyond a
/// single per-device counter map.
///
/// ```
/// use secretary_core::vault::{clock_relation, ClockRelation, VectorClockEntry};
///
/// let a = vec![VectorClockEntry { device_uuid: [1; 16], counter: 3 }];
/// let b = vec![VectorClockEntry { device_uuid: [1; 16], counter: 5 }];
/// assert_eq!(clock_relation(&a, &b), ClockRelation::IncomingDominates);
/// ```
pub fn clock_relation(local: &[VectorClockEntry], incoming: &[VectorClockEntry]) -> ClockRelation {
    let mut local_greater_anywhere = false;
    let mut incoming_greater_anywhere = false;

    let mut all_devices: BTreeMap<[u8; 16], (u64, u64)> = BTreeMap::new();
    for entry in local {
        all_devices.entry(entry.device_uuid).or_insert((0, 0)).0 = entry.counter;
    }
    for entry in incoming {
        all_devices.entry(entry.device_uuid).or_insert((0, 0)).1 = entry.counter;
    }

    for &(l, i) in all_devices.values() {
        match l.cmp(&i) {
            std::cmp::Ordering::Greater => local_greater_anywhere = true,
            std::cmp::Ordering::Less => incoming_greater_anywhere = true,
            std::cmp::Ordering::Equal => {}
        }
        if local_greater_anywhere && incoming_greater_anywhere {
            return ClockRelation::Concurrent;
        }
    }

    match (local_greater_anywhere, incoming_greater_anywhere) {
        (false, false) => ClockRelation::Equal,
        (false, true) => ClockRelation::IncomingDominates,
        (true, false) => ClockRelation::IncomingDominated,
        (true, true) => ClockRelation::Concurrent,
    }
}

/// Component-wise maximum of two vector clocks, sorted ascending by
/// `device_uuid` per `docs/vault-format.md` §6.1.
///
/// Pure function. Does **not** apply `+1` for any "merging device" —
/// that is the caller's (`tick_for_device` for
/// [`merge_block`](super::merge_block) and the sync commit,
/// `vault::orchestrators::resign`'s crate-internal `tick_clock` for the
/// vault writers). The merge primitive here only computes the join in the
/// lattice of vector clocks.
///
/// Properties (proved by `core/tests/proptest.rs` in a subsequent
/// commit):
///
/// - **Commutative**: `merge_vector_clocks(a, b) == merge_vector_clocks(b, a)`.
/// - **Associative**: `merge(merge(a, b), c) == merge(a, merge(b, c))`.
/// - **Idempotent**: `merge(a, a) == a` (after the canonical sort).
///
/// ```
/// use secretary_core::vault::{merge_vector_clocks, VectorClockEntry};
///
/// let a = vec![VectorClockEntry { device_uuid: [1; 16], counter: 3 }];
/// let b = vec![VectorClockEntry { device_uuid: [2; 16], counter: 7 }];
/// let merged = merge_vector_clocks(&a, &b);
/// assert_eq!(merged.len(), 2);
/// assert_eq!(merged[0].device_uuid, [1; 16]);
/// assert_eq!(merged[0].counter, 3);
/// assert_eq!(merged[1].device_uuid, [2; 16]);
/// assert_eq!(merged[1].counter, 7);
/// ```
pub fn merge_vector_clocks(
    a: &[VectorClockEntry],
    b: &[VectorClockEntry],
) -> Vec<VectorClockEntry> {
    let mut max_counters: BTreeMap<[u8; 16], u64> = BTreeMap::new();
    for entry in a.iter().chain(b.iter()) {
        let cell = max_counters.entry(entry.device_uuid).or_insert(0);
        if entry.counter > *cell {
            *cell = entry.counter;
        }
    }
    max_counters
        .into_iter()
        .map(|(device_uuid, counter)| VectorClockEntry {
            device_uuid,
            counter,
        })
        .collect()
}

/// Apply `+1` to `device`'s component of `clock`, inserting a fresh
/// entry at counter `1` when the device has no current entry. The
/// result is sorted ascending by `device_uuid` to keep the §6.1
/// wire-format invariant in the in-memory representation.
///
/// Mirrors the orchestrator layer's crate-internal `tick_clock` but is
/// pure (takes `clock` by value, returns a new `Vec`) and produces a
/// layer-local error rather than `VaultError` so this module stays
/// independent of the umbrella enum. Four callers:
/// [`merge_block`](super::merge_block)'s concurrent arm, `sync::prepare`'s
/// once-per-merge N-way tick (#751), and `sync::commit::write`'s
/// manifest-clock tick (#744) and keep-local block-clock tick (#759).
pub(crate) fn tick_for_device(
    clock: Vec<VectorClockEntry>,
    device: [u8; 16],
) -> Result<Vec<VectorClockEntry>, ConflictError> {
    let mut clock = clock;
    let mut found = false;
    for entry in clock.iter_mut() {
        if entry.device_uuid == device {
            entry.counter = entry
                .counter
                .checked_add(1)
                .ok_or(ConflictError::ClockOverflow {
                    device_uuid: device,
                })?;
            found = true;
            break;
        }
    }
    if !found {
        let pos = clock
            .iter()
            .position(|e| e.device_uuid > device)
            .unwrap_or(clock.len());
        clock.insert(
            pos,
            VectorClockEntry {
                device_uuid: device,
                counter: 1,
            },
        );
    }
    Ok(clock)
}

#[cfg(test)]
mod tests;
