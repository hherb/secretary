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
/// already lost to a live copy (#763). That live record is kept instead of the
/// local one, whose content is older, and is written only if its clock would
/// not outlast the tombstone.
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
    if kept.last_mod_ms <= death_clock {
        kept.tombstoned_at_ms = death_clock;
        resurrect(&mut kept, device_uuid, now_ms);
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::secret::SecretString;
    use crate::sync::bundle::ManifestHash;
    use crate::sync::draft::RecordTombstoneVeto;
    use crate::sync::outcome::DiffPlan;
    use crate::vault::conflict::merge_record;
    use crate::vault::record::{RecordField, RecordFieldValue, UnknownValue};
    use std::collections::BTreeMap;

    /// Fixed UUID bytes used across the table tests. Picked from the
    /// 0xAA / 0xBB / 0xCC space already used in `draft.rs` so the
    /// fixture bytes stay readable in failing-test output.
    const VETO_BLOCK_ID: [u8; 16] = [0xBB; 16];
    const VETO_TOMBSTONER_DEVICE: [u8; 16] = [0xCC; 16];
    const DRAFT_VAULT_UUID: [u8; 16] = [9; 16];
    /// Synthetic tombstone clock used by the peer side; chosen so that
    /// `local_state.last_mod_ms` (100) is strictly less than this and
    /// the resurrection-vs-tombstone story is self-consistent in
    /// failing-test output.
    const DISK_TOMBSTONE_AT_MS: u64 = 200;
    /// The commit's wall clock, after the tombstone.
    const NOW_MS: u64 = 1_000;
    /// The `draft.merging_device` every draft here carries.
    const MERGING_DEVICE: [u8; 16] = [0xDD; 16];
    /// The device that wrote the local copy's fields.
    const LOCAL_DEVICE: [u8; 16] = [0xEE; 16];

    /// Construct a minimal well-formed live [`Record`]. `last_mod_ms`
    /// doubles as the synthetic clock anchor; `created_at_ms` is set
    /// 1000 ms earlier so `created_at_ms <= last_mod_ms` holds.
    fn rec(uuid: u8, last_mod_ms: u64) -> Record {
        Record {
            record_uuid: [uuid; 16],
            record_type: "kv".into(),
            fields: BTreeMap::new(),
            tags: Vec::new(),
            created_at_ms: last_mod_ms.saturating_sub(1_000),
            last_mod_ms,
            tombstone: false,
            tombstoned_at_ms: 0,
            unknown: BTreeMap::new(),
        }
    }

    /// Minimal [`RecordTombstoneVeto`] whose `local_state` is the live
    /// record with `last_mod_ms = 100`.
    fn veto(uuid: u8) -> RecordTombstoneVeto {
        RecordTombstoneVeto {
            record_id: [uuid; 16],
            block_id: VETO_BLOCK_ID,
            local_state: rec(uuid, 100),
            disk_tombstone_at_ms: DISK_TOMBSTONE_AT_MS,
            disk_tombstoner_device: VETO_TOMBSTONER_DEVICE,
        }
    }

    fn draft_with_vetoes(vetoes: Vec<RecordTombstoneVeto>, merged: Vec<Record>) -> DraftMerge {
        DraftMerge {
            vault_uuid: DRAFT_VAULT_UUID,
            plan: DiffPlan {
                diverging_blocks: vec![],
            },
            manifest_hash: ManifestHash([0; 32]),
            merged_records: merged,
            vetoes,
            collisions: vec![],
            post_merge_clock: vec![],
            merging_device: MERGING_DEVICE,
            per_block_clocks: BTreeMap::new(),
            per_block_records: BTreeMap::new(),
            per_block_meta: BTreeMap::new(),
            merged_trash: Vec::new(),
        }
    }

    /// Empty vetoes + empty decisions is a no-op: the merged record
    /// set is returned unchanged. This is the silent-merge happy path.
    #[test]
    fn empty_vetoes_empty_decisions_returns_unchanged_records() {
        let d = draft_with_vetoes(vec![], vec![rec(1, 100)]);
        let out = apply_decisions(&d, &[], NOW_MS).expect("ok");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].record_uuid, [1; 16]);
    }

    /// `rec(1, last_mod_ms)` with one text field written at the same clock.
    fn rec_with_field(last_mod_ms: u64, value: &str) -> Record {
        let field = RecordField {
            value: RecordFieldValue::Text(SecretString::from(value)),
            last_mod: last_mod_ms,
            device_uuid: LOCAL_DEVICE,
            unknown: BTreeMap::new(),
        };
        Record {
            fields: BTreeMap::from([("k".to_string(), field)]),
            ..rec(1, last_mod_ms)
        }
    }

    fn unknown(key: &str) -> BTreeMap<String, UnknownValue> {
        let v = UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical cbor");
        BTreeMap::from([(key.to_string(), v)])
    }

    /// Apply one `KeepLocal` of `local` to a draft whose merged record is
    /// `merged`, and return the record it writes.
    fn kept(local: &Record, merged: Record, now_ms: u64) -> Record {
        let v = RecordTombstoneVeto {
            local_state: local.clone(),
            ..veto(1)
        };
        let d = draft_with_vetoes(vec![v], vec![merged]);
        let keep = VetoDecision::KeepLocal { record_id: [1; 16] };
        let out = apply_decisions(&d, &[keep], now_ms).expect("ok");
        assert_eq!(out.len(), 1);
        out.into_iter().next().expect("one record")
    }

    /// `KeepLocal` over a tombstoned merged record writes the local content
    /// as a resurrection (#1008): clocked past the tombstone even when this
    /// device's clock is at or behind it, the death clock kept, the fields
    /// re-clocked to the merging device, both sides' `unknown` keys kept. The
    /// result beats the tombstone it answers, fields intact, in both merge
    /// orders.
    #[test]
    fn keep_local_resurrects_the_record_past_the_tombstone() {
        let local = Record {
            tags: vec!["local".into()],
            unknown: unknown("x_local"),
            ..rec_with_field(100, "kept")
        };
        let tombstoned = Record {
            record_type: "peer".into(),
            tombstone: true,
            tombstoned_at_ms: DISK_TOMBSTONE_AT_MS,
            unknown: unknown("x_peer"),
            ..rec(1, DISK_TOMBSTONE_AT_MS)
        };
        for (now_ms, write_ms) in [
            (NOW_MS, NOW_MS),
            (DISK_TOMBSTONE_AT_MS, DISK_TOMBSTONE_AT_MS + 1),
            (DISK_TOMBSTONE_AT_MS - 50, DISK_TOMBSTONE_AT_MS + 1),
        ] {
            let out = kept(&local, tombstoned.clone(), now_ms);
            assert!(!out.tombstone, "now_ms = {now_ms}");
            assert_eq!(out.last_mod_ms, write_ms);
            assert_eq!(out.tombstoned_at_ms, DISK_TOMBSTONE_AT_MS);
            assert_eq!(
                (&out.record_type, &out.tags),
                (&local.record_type, &local.tags)
            );
            let field = &out.fields["k"];
            assert_eq!(field.value, local.fields["k"].value);
            assert_eq!(
                (field.last_mod, field.device_uuid),
                (write_ms, MERGING_DEVICE)
            );
            assert_eq!(
                out.unknown.keys().collect::<Vec<_>>(),
                ["x_local", "x_peer"]
            );
            for (l, r) in [(&out, &tombstoned), (&tombstoned, &out)] {
                let merged = merge_record(l, r).merged;
                assert!(!merged.tombstone, "the keep wins (now_ms = {now_ms})");
                assert_eq!(merged.fields, out.fields);
            }
        }
    }

    /// The veto can name a tombstone the merge already discarded, since it
    /// is checked against every folded copy (#763). `KeepLocal` then leaves
    /// a merged live record that outlasts the tombstone alone, rather than
    /// writing the older local copy over it.
    #[test]
    fn keep_local_leaves_a_newer_live_merged_record_alone() {
        let newer = Record {
            tombstoned_at_ms: DISK_TOMBSTONE_AT_MS,
            ..rec_with_field(DISK_TOMBSTONE_AT_MS + 100, "newer")
        };
        let out = kept(&rec_with_field(100, "old"), newer.clone(), NOW_MS);
        assert_eq!(out, newer);
    }

    /// A merged live record whose clock does NOT outlast the vetoed
    /// tombstone: one kept before #1008's fix, whose block clock dominates
    /// the tombstone's copy, so the merge adopted it whole. It is written
    /// past the tombstone too, keeping its own content.
    #[test]
    fn keep_local_moves_a_live_merged_record_past_the_tombstone() {
        for merged_ms in [DISK_TOMBSTONE_AT_MS, DISK_TOMBSTONE_AT_MS - 50] {
            let merged = rec_with_field(merged_ms, "merged");
            let out = kept(&rec_with_field(100, "old"), merged.clone(), NOW_MS);
            assert_eq!(
                (out.last_mod_ms, out.tombstoned_at_ms),
                (NOW_MS, DISK_TOMBSTONE_AT_MS),
                "merged_ms = {merged_ms}"
            );
            assert_eq!(out.fields["k"].value, merged.fields["k"].value);
            assert_eq!(out.fields["k"].last_mod, NOW_MS);
        }
    }

    /// `AcceptTombstone` is a no-op: the merged set already holds the
    /// tombstoned record (the merge wrote the death clock), and the
    /// decision just records caller assent.
    #[test]
    fn accept_tombstone_is_noop() {
        let tombstoned = Record {
            tombstone: true,
            tombstoned_at_ms: DISK_TOMBSTONE_AT_MS,
            ..rec(1, DISK_TOMBSTONE_AT_MS)
        };
        let d = draft_with_vetoes(vec![veto(1)], vec![tombstoned]);
        let out = apply_decisions(
            &d,
            &[VetoDecision::AcceptTombstone { record_id: [1; 16] }],
            NOW_MS,
        )
        .expect("ok");
        assert_eq!(out.len(), 1);
        assert!(out[0].tombstone);
    }

    /// A veto whose record is absent from `merged_records` (a dominating
    /// copy that dropped it) is refused as `InvalidArgument` on
    /// `KeepLocal`, not a panic.
    #[test]
    fn keep_local_on_a_record_absent_from_the_merge_is_invalid_argument() {
        let d = draft_with_vetoes(vec![veto(1)], vec![rec(2, 100)]);
        let err = apply_decisions(
            &d,
            &[VetoDecision::KeepLocal { record_id: [1; 16] }],
            NOW_MS,
        )
        .expect_err("expected invalid argument");
        assert!(
            matches!(err, SyncError::InvalidArgument { .. }),
            "unexpected: {err:?}"
        );
    }

    /// Two vetoes, one decision → `MissingVetoDecision` points at the
    /// smallest unmatched veto `record_id` (BTreeSet ordering is
    /// canonical).
    #[test]
    fn missing_decision_returns_missing_veto_decision() {
        let d = draft_with_vetoes(vec![veto(1), veto(2)], vec![rec(1, 100), rec(2, 100)]);
        let err = apply_decisions(
            &d,
            &[VetoDecision::KeepLocal { record_id: [1; 16] }],
            NOW_MS,
        )
        .expect_err("expected missing");
        match err {
            SyncError::MissingVetoDecision { record_id } => assert_eq!(record_id, [2; 16]),
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// One veto, two decisions (one matching, one stray) → the stray
    /// fires `UnknownVetoDecision`.
    #[test]
    fn unknown_decision_returns_unknown_veto_decision() {
        let d = draft_with_vetoes(vec![veto(1)], vec![rec(1, 100)]);
        let err = apply_decisions(
            &d,
            &[
                VetoDecision::KeepLocal { record_id: [1; 16] },
                VetoDecision::KeepLocal { record_id: [9; 16] },
            ],
            NOW_MS,
        )
        .expect_err("expected unknown");
        match err {
            SyncError::UnknownVetoDecision { record_id } => assert_eq!(record_id, [9; 16]),
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// Two decisions for one `record_id` are refused as
    /// `DuplicateVetoDecision`, whether they agree (two `KeepLocal`) or
    /// conflict (`KeepLocal` + `AcceptTombstone`), so neither is silently
    /// dropped (#98).
    #[test]
    fn duplicate_decisions_for_same_id_are_refused() {
        let d = draft_with_vetoes(vec![veto(1)], vec![rec(1, 100)]);
        for second in [
            VetoDecision::KeepLocal { record_id: [1; 16] },
            VetoDecision::AcceptTombstone { record_id: [1; 16] },
        ] {
            let err = apply_decisions(
                &d,
                &[VetoDecision::KeepLocal { record_id: [1; 16] }, second],
                NOW_MS,
            )
            .expect_err("expected duplicate");
            match err {
                SyncError::DuplicateVetoDecision { record_id } => assert_eq!(record_id, [1; 16]),
                other => panic!("unexpected: {other:?}"),
            }
        }
    }

    /// With two ids each decided twice, the smallest is reported,
    /// whatever order the caller listed them in.
    #[test]
    fn duplicate_decision_reports_the_smallest_repeated_id() {
        let d = draft_with_vetoes(vec![veto(1), veto(2)], vec![rec(1, 100), rec(2, 100)]);
        let err = apply_decisions(
            &d,
            &[
                VetoDecision::KeepLocal { record_id: [2; 16] },
                VetoDecision::AcceptTombstone { record_id: [1; 16] },
                VetoDecision::AcceptTombstone { record_id: [2; 16] },
                VetoDecision::KeepLocal { record_id: [1; 16] },
            ],
            NOW_MS,
        )
        .expect_err("expected duplicate");
        match err {
            SyncError::DuplicateVetoDecision { record_id } => assert_eq!(record_id, [1; 16]),
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// Missing and Unknown outrank Duplicate: a repeated stray is
    /// reported as Unknown, so the established precedence is unchanged.
    #[test]
    fn unknown_outranks_duplicate() {
        let d = draft_with_vetoes(vec![veto(1)], vec![rec(1, 100)]);
        let err = apply_decisions(
            &d,
            &[
                VetoDecision::KeepLocal { record_id: [1; 16] },
                VetoDecision::KeepLocal { record_id: [9; 16] },
                VetoDecision::KeepLocal { record_id: [9; 16] },
            ],
            NOW_MS,
        )
        .expect_err("expected unknown");
        assert!(
            matches!(err, SyncError::UnknownVetoDecision { record_id } if record_id == [9; 16]),
            "unexpected: {err:?}"
        );
    }
}
