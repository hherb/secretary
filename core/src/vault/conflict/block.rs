//! Per-block merge (`docs/crypto-design.md` §11, §11.2).

use std::collections::{BTreeMap, BTreeSet};

use super::super::block::{BlockPlaintext, VectorClockEntry};
use super::super::record::Record;
use super::{
    clock_relation, merge_record, merge_unknown_map, merge_vector_clocks, tick_for_device,
    ClockRelation, ConflictError, FieldCollision,
};

/// A record where the per-record merge surfaced one or more
/// [`FieldCollision`]s. The per-record LWW winner is already in the
/// merged block plaintext; this struct is the informational view the
/// caller can hand to a UI for explicit conflict resolution.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordCollision {
    /// The record whose merge produced collisions.
    pub record_uuid: [u8; 16],
    /// Field-level collisions for this record. Sorted ascending by
    /// `field_name` (inherited from [`FieldCollision`]'s ordering).
    pub field_collisions: Vec<FieldCollision>,
}

/// The result of merging two block plaintexts.
///
/// `merged` and `vector_clock` are the persisted outputs (caller writes
/// these to disk via the orchestrator layer). `relation` records which
/// branch [`merge_block`] took so callers can introspect the merge.
/// `collisions` is the informational per-record collision list; sorted
/// ascending by `record_uuid`. Empty when `relation` is not
/// [`ClockRelation::Concurrent`] (no per-record merge happens for the
/// other relations — the dominant block is adopted as-is).
#[derive(Debug, Clone, PartialEq)]
pub struct MergedBlock {
    /// Merged plaintext. For non-Concurrent relations this is a clone
    /// of the dominant side (or `local` for `Equal`). For Concurrent
    /// relations this is the per-record merge output.
    pub merged: BlockPlaintext,
    /// Merged vector clock. For non-Concurrent relations this is the
    /// dominant side's clock unchanged. For Concurrent relations this
    /// is `merge_vector_clocks(local_clock, remote_clock)` with `+1`
    /// applied to `merging_device`'s component (a fresh entry inserted
    /// when the merging device has none).
    pub vector_clock: Vec<VectorClockEntry>,
    /// Which branch the merge took.
    pub relation: ClockRelation,
    /// Per-record collisions encountered during a Concurrent merge.
    /// Empty for the other relations.
    pub collisions: Vec<RecordCollision>,
}

/// Top-level per-block merge primitive (`docs/crypto-design.md` §11).
///
/// Inspects the [`ClockRelation`] between `local_clock` and
/// `remote_clock` and dispatches:
///
/// - [`Equal`](ClockRelation::Equal) — return `local` and
///   `local_clock` unchanged.
/// - [`IncomingDominates`](ClockRelation::IncomingDominates) — return
///   `remote` and `remote_clock` unchanged. The remote replica
///   captures all of local's history plus more.
/// - [`IncomingDominated`](ClockRelation::IncomingDominated) — return
///   `local` and `local_clock` unchanged. Mirror of the above.
/// - [`Concurrent`](ClockRelation::Concurrent) — run the per-record
///   union + per-record merge per §11; return a freshly-constructed
///   block plaintext, a vector clock equal to
///   `merge_vector_clocks(local_clock, remote_clock)` with `+1`
///   applied to `merging_device`, and the per-record collision list.
///
/// **Precondition** — `local.block_uuid == remote.block_uuid`. A
/// mismatch is surfaced as [`ConflictError::BlockUuidMismatch`] so the
/// caller can route a programmer error distinctly from a merge
/// outcome.
///
/// Pure function (no I/O, no `unsafe`). The only error path is
/// `BlockUuidMismatch` plus the `ClockOverflow` corner case during the
/// Concurrent branch's `+1` tick.
pub fn merge_block(
    local: &BlockPlaintext,
    local_clock: &[VectorClockEntry],
    remote: &BlockPlaintext,
    remote_clock: &[VectorClockEntry],
    merging_device: [u8; 16],
) -> Result<MergedBlock, ConflictError> {
    if local.block_uuid != remote.block_uuid {
        return Err(ConflictError::BlockUuidMismatch {
            local: local.block_uuid,
            remote: remote.block_uuid,
        });
    }

    let relation = clock_relation(local_clock, remote_clock);

    match relation {
        ClockRelation::Equal => Ok(MergedBlock {
            merged: local.clone(),
            vector_clock: local_clock.to_vec(),
            relation,
            collisions: Vec::new(),
        }),
        ClockRelation::IncomingDominates => Ok(MergedBlock {
            merged: remote.clone(),
            vector_clock: remote_clock.to_vec(),
            relation,
            collisions: Vec::new(),
        }),
        ClockRelation::IncomingDominated => Ok(MergedBlock {
            merged: local.clone(),
            vector_clock: local_clock.to_vec(),
            relation,
            collisions: Vec::new(),
        }),
        ClockRelation::Concurrent => {
            let (merged_pt, collisions) = concurrent_merge_plaintext(local, remote);
            let max_clock = merge_vector_clocks(local_clock, remote_clock);
            let bumped = tick_for_device(max_clock, merging_device)?;
            Ok(MergedBlock {
                merged: merged_pt,
                vector_clock: bumped,
                relation,
                collisions,
            })
        }
    }
}

/// Per-record union + per-record merge for the Concurrent branch of
/// [`merge_block`]. Records emerge sorted ascending by `record_uuid`
/// for canonical determinism.
fn concurrent_merge_plaintext(
    local: &BlockPlaintext,
    remote: &BlockPlaintext,
) -> (BlockPlaintext, Vec<RecordCollision>) {
    let mut local_lookup: BTreeMap<[u8; 16], &Record> = BTreeMap::new();
    let mut remote_lookup: BTreeMap<[u8; 16], &Record> = BTreeMap::new();
    for r in &local.records {
        local_lookup.insert(r.record_uuid, r);
    }
    for r in &remote.records {
        remote_lookup.insert(r.record_uuid, r);
    }

    let all_uuids: BTreeSet<[u8; 16]> = local_lookup
        .keys()
        .chain(remote_lookup.keys())
        .copied()
        .collect();

    let mut merged_records: Vec<Record> = Vec::with_capacity(all_uuids.len());
    let mut record_collisions: Vec<RecordCollision> = Vec::new();

    for uuid in all_uuids {
        let merged = match (local_lookup.get(&uuid), remote_lookup.get(&uuid)) {
            (Some(&l), Some(&r)) => {
                let m = merge_record(l, r);
                if !m.collisions.is_empty() {
                    record_collisions.push(RecordCollision {
                        record_uuid: uuid,
                        field_collisions: m.collisions,
                    });
                }
                m.merged
            }
            (Some(&l), None) => l.clone(),
            (None, Some(&r)) => r.clone(),
            (None, None) => unreachable!("BTreeSet union excludes the absent-from-both case"),
        };
        merged_records.push(merged);
    }

    let merged_pt = BlockPlaintext {
        block_version: local.block_version.max(remote.block_version),
        block_uuid: local.block_uuid,
        block_name: merge_block_name(&local.block_name, &remote.block_name),
        schema_version: local.schema_version.max(remote.schema_version),
        records: merged_records,
        unknown: merge_unknown_map(&local.unknown, &remote.unknown),
    };

    (merged_pt, record_collisions)
}

/// `block_name` LWW per §11.2: lex-larger UTF-8 byte string wins.
fn merge_block_name(l: &str, r: &str) -> String {
    if l.as_bytes() >= r.as_bytes() {
        l.to_string()
    } else {
        r.to_string()
    }
}

#[cfg(test)]
mod tests;
