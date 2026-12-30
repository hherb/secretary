//! `apply_decisions` — pure helper enforcing the
//! [`crate::sync::DraftMerge::vetoes`] ↔ [`crate::sync::VetoDecision`]
//! bijection and applying the per-decision record adjustment.
//!
//! The vector clock + manifest fields stay on `draft`; callers re-read
//! them after this helper to build the new on-disk manifest. Consumed
//! by [`super::commit_with_decisions`].

use std::collections::{BTreeMap, BTreeSet};

use crate::sync::draft::{DraftMerge, RecordId, RecordTombstoneVeto, VetoDecision};
use crate::sync::error::SyncError;
use crate::vault::conflict::{death_clock_of, merge_unknown_map, resurrect};
use crate::vault::record::Record;

/// Apply caller decisions to a [`DraftMerge`]'s `merged_records`, after
/// enforcing a strict bijection between `draft.vetoes` and `decisions`.
///
/// Bijection rules:
/// - Every `decision.record_id()` is in `{v.record_id for v in draft.vetoes}`
/// - Every `veto.record_id` is in `{d.record_id() for d in decisions}`
///
/// - No `record_id` is decided more than once (#98): two decisions for one
///   id, agreeing or not, would otherwise collapse silently.
///
/// Violations → typed [`SyncError::MissingVetoDecision`] /
/// [`SyncError::UnknownVetoDecision`] / [`SyncError::DuplicateVetoDecision`],
/// checked in that order. The error always points at the smallest
/// offending `record_id` in canonical sort order so test assertions are
/// deterministic.
///
/// Semantics per veto/decision pair:
/// - [`VetoDecision::KeepLocal`] — the record is live and outlasts the
///   tombstone the veto names: see `keep_local`. A write it needs is
///   `draft.merging_device`'s, at `now_ms`.
/// - [`VetoDecision::AcceptTombstone`] — leave the record in
///   `merged_records` as-is (the merge already wrote the death clock).
///
/// Pure function: takes `&DraftMerge` + `&[VetoDecision]`, returns
/// `Result<Vec<Record>, SyncError>` (the post-decision record set,
/// sorted by `record_uuid` to match `prepare_merge`'s output shape).
pub(crate) fn apply_decisions(
    draft: &DraftMerge,
    decisions: &[VetoDecision],
    now_ms: u64,
) -> Result<Vec<Record>, SyncError> {
    // Index vetoes by record_id so the KeepLocal lookup below is O(log n)
    // and structurally cannot fail once the bijection check passes.
    let vetoes_by_id: BTreeMap<RecordId, &RecordTombstoneVeto> =
        draft.vetoes.iter().map(|v| (v.record_id, v)).collect();
    let decision_ids: BTreeSet<RecordId> = decisions.iter().map(|d| d.record_id()).collect();

    // Bijection check. BTreeSet view of vetoes_by_id.keys() preserves
    // canonical-sort ordering so the smallest offending id is reported
    // deterministically by test assertions.
    let veto_ids: BTreeSet<RecordId> = vetoes_by_id.keys().copied().collect();
    if let Some(missing) = veto_ids.difference(&decision_ids).next() {
        return Err(SyncError::MissingVetoDecision {
            record_id: *missing,
        });
    }
    if let Some(unknown) = decision_ids.difference(&veto_ids).next() {
        return Err(SyncError::UnknownVetoDecision {
            record_id: *unknown,
        });
    }
    // Checked last so Missing/Unknown keep their precedence; sorting makes
    // the first adjacent repeat the smallest repeated id (#98).
    let mut sorted_ids: Vec<RecordId> = decisions.iter().map(|d| d.record_id()).collect();
    sorted_ids.sort_unstable();
    if let Some(pair) = sorted_ids.windows(2).find(|w| w[0] == w[1]) {
        return Err(SyncError::DuplicateVetoDecision { record_id: pair[0] });
    }

    // Index merged records by id for O(log n) per-decision update and
    // canonical sort-by-uuid output (matches prepare_merge::merged_records
    // construction via BTreeMap::into_values).
    let mut records_by_id: BTreeMap<RecordId, Record> = draft
        .merged_records
        .iter()
        .cloned()
        .map(|r| (r.record_uuid, r))
        .collect();

    for d in decisions {
        match d {
            VetoDecision::AcceptTombstone { .. } => {}
            VetoDecision::KeepLocal { record_id } => {
                // Infallible: the bijection check above guarantees every
                // decision.record_id is a key.
                let veto = vetoes_by_id
                    .get(record_id)
                    .expect("bijection check guarantees a veto for this decision.record_id");
                // Fallible: prepare_merge's veto pass walks the canonical
                // copy's records, so a fold whose dominating copy dropped
                // a record (an owner-signed copy no legitimate writer
                // produces) can veto a record absent from merged_records.
                let slot =
                    records_by_id
                        .get_mut(record_id)
                        .ok_or_else(|| SyncError::InvalidArgument {
                            detail: format!(
                                "veto record {record_id:02x?} is not in draft.merged_records"
                            ),
                        })?;
                *slot = keep_local(veto, slot, draft.merging_device, now_ms);
            }
        }
    }
    Ok(records_by_id.into_values().collect())
}

/// The record a [`VetoDecision::KeepLocal`] writes, given what the merge made
/// of it.
///
/// Where the merge tombstoned the record, this is a resurrection
/// (crypto-design §11.3) of the merged record with the local content: written
/// back at its own clock the local copy would still be older than the
/// tombstone, and the next merge to meet that tombstone would undo the user's
/// choice (#1008). `unknown` keeps both sides' keys, as §11.1 does on every
/// outcome.
///
/// In a fold of three or more copies the veto can name a tombstone that has
/// already lost to a live copy (#763). That live record, whose edit is newer, is
/// kept instead of the local one. It is written only if its clocks do not carry
/// it past the tombstone: its own, or its death clock, without which the next
/// merge would drop the fields written before the deletion.
fn keep_local(
    veto: &RecordTombstoneVeto,
    merged: &Record,
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Record {
    let local = &veto.local_state;
    let mut kept = merged.clone();
    if merged.tombstone {
        kept.record_type = local.record_type.clone();
        kept.tags = local.tags.clone();
        kept.fields = local.fields.clone();
        kept.unknown = merge_unknown_map(&local.unknown, &merged.unknown);
    }
    let death_clock = death_clock_of(merged).max(veto.disk_tombstone_at_ms);
    if kept.last_mod_ms <= death_clock || kept.tombstoned_at_ms < death_clock {
        kept.tombstoned_at_ms = death_clock;
        // Never below the clock the record already has.
        resurrect(&mut kept, device_uuid, now_ms.max(merged.last_mod_ms));
    }
    kept
}

#[cfg(test)]
mod tests;
