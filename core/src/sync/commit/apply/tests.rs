//! Unit tests for [`super::apply_decisions`].

use super::*;
use crate::crypto::secret::SecretString;
use crate::sync::bundle::ManifestHash;
use crate::sync::commit::block_rewrite::written_block_clocks;
use crate::sync::draft::{MergedBlockMeta, RecordTombstoneVeto};
use crate::sync::outcome::DiffPlan;
use crate::vault::conflict::{merge_record, tick_for_device};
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

/// A well-formed tombstone: deleted at `at_ms`, no fields.
fn tombstone_of(uuid: u8, at_ms: u64) -> Record {
    Record {
        tombstone: true,
        tombstoned_at_ms: at_ms,
        ..rec(uuid, at_ms)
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
        created_at_ms: 90,
        unknown: unknown("x_local"),
        ..rec_with_field(100, "kept")
    };
    let tombstoned = Record {
        record_type: "peer".into(),
        created_at_ms: 40,
        unknown: unknown("x_peer"),
        // An adopted tombstone can still hold the peer's fields.
        fields: BTreeMap::from([(
            "peer_only".to_string(),
            rec_with_field(150, "peer").fields["k"].clone(),
        )]),
        ..tombstone_of(1, DISK_TOMBSTONE_AT_MS)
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
        assert_eq!(out.created_at_ms, 40, "the merge's value (§11.1)");
        assert_eq!(out.fields.len(), 1, "the peer's fields are discarded");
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

/// A live merged record can sit at or below its OWN death clock: a build
/// before #769's fix stamped a restore with the raw wall clock. It is written
/// past that clock, also when it is later than the tombstone the veto names.
#[test]
fn keep_local_moves_a_live_merged_record_past_its_own_death_clock() {
    for death_ms in [DISK_TOMBSTONE_AT_MS, DISK_TOMBSTONE_AT_MS + 100] {
        let merged = Record {
            tombstoned_at_ms: death_ms,
            ..rec_with_field(death_ms, "merged")
        };
        let out = kept(&rec_with_field(100, "old"), merged.clone(), NOW_MS);
        assert_eq!((out.last_mod_ms, out.tombstoned_at_ms), (NOW_MS, death_ms));
        let later = merge_record(&out, &tombstone_of(1, death_ms)).merged;
        assert!(!later.tombstone, "death_ms = {death_ms}");
        assert_eq!(later.fields["k"].value, merged.fields["k"].value);
    }
}

/// Each decision writes its own veto's content into its own record. The
/// record keeps the merge's uuid, so a mixed-up lookup would put one entry's
/// secret into another with no error.
#[test]
fn each_keep_local_writes_its_own_records_content() {
    let v = |uuid: u8, value: &str| RecordTombstoneVeto {
        local_state: Record {
            record_uuid: [uuid; 16],
            ..rec_with_field(100, value)
        },
        ..veto(uuid)
    };
    let dead = |uuid: u8| tombstone_of(uuid, DISK_TOMBSTONE_AT_MS);
    let d = draft_with_vetoes(
        vec![v(1, "one"), v(2, "two"), v(3, "three")],
        vec![dead(1), dead(2), dead(3)],
    );
    let out = apply_decisions(
        &d,
        &[
            VetoDecision::KeepLocal { record_id: [2; 16] },
            VetoDecision::AcceptTombstone { record_id: [3; 16] },
            VetoDecision::KeepLocal { record_id: [1; 16] },
        ],
        NOW_MS,
    )
    .expect("ok");
    for (record, value) in out.iter().zip(["one", "two"]) {
        assert!(!record.tombstone);
        assert_eq!(
            record.fields["k"].value,
            RecordFieldValue::Text(SecretString::from(value))
        );
    }
    assert_eq!(out[2], dead(3), "an accepted tombstone is untouched");
}

/// Of two adopted blocks, only the one holding the record a decision changed
/// is ticked; the other keeps the clock of the copy it was adopted from.
#[test]
fn only_the_block_a_decision_changed_is_ticked() {
    const OTHER_BLOCK_ID: [u8; 16] = [0xBC; 16];
    let mut accepted = veto(2);
    accepted.block_id = OTHER_BLOCK_ID;
    let dead = |uuid: u8| tombstone_of(uuid, DISK_TOMBSTONE_AT_MS);
    let mut d = draft_with_vetoes(vec![veto(1), accepted], vec![dead(1), dead(2)]);
    let adopted = tick_for_device(Vec::new(), LOCAL_DEVICE).expect("clock");
    for block_id in [VETO_BLOCK_ID, OTHER_BLOCK_ID] {
        d.plan.diverging_blocks.push(block_id);
        d.per_block_clocks.insert(block_id, adopted.clone());
        let meta = MergedBlockMeta {
            block_name: String::new(),
            unknown: BTreeMap::new(),
            block_version: 1,
            schema_version: 1,
            adopted_copy_clock: true,
            added_entry: None,
        };
        d.per_block_meta.insert(block_id, meta);
    }
    let out = apply_decisions(
        &d,
        &[
            VetoDecision::KeepLocal { record_id: [1; 16] },
            VetoDecision::AcceptTombstone { record_id: [2; 16] },
        ],
        NOW_MS,
    )
    .expect("ok");
    let clocks = written_block_clocks(&d, &out).expect("clocks");
    assert_eq!(clocks[&VETO_BLOCK_ID].len(), 2, "ticked for this device");
    assert_eq!(clocks[&OTHER_BLOCK_ID], adopted);
}

/// A live merged record can outlast the tombstone by its own clock and still
/// not know the death clock: kept by a build before #1008's fix, then edited.
/// Left as it is, the next merge with the tombstone would drop the field
/// written before the deletion. `KeepLocal` moves the whole record past the
/// tombstone, never to a clock below the one it already has.
#[test]
fn keep_local_records_a_death_clock_the_live_merged_record_lacks() {
    let edited_ms = DISK_TOMBSTONE_AT_MS + 100;
    let mut merged = rec_with_field(edited_ms, "edited");
    merged.fields.insert(
        "untouched".to_string(),
        rec_with_field(100, "untouched").fields["k"].clone(),
    );
    let tombstone = tombstone_of(1, DISK_TOMBSTONE_AT_MS);
    for (now_ms, write_ms) in [(NOW_MS, NOW_MS), (edited_ms - 50, edited_ms)] {
        let out = kept(&rec_with_field(100, "old"), merged.clone(), now_ms);
        assert_eq!(
            (out.last_mod_ms, out.tombstoned_at_ms),
            (write_ms, DISK_TOMBSTONE_AT_MS),
            "now_ms = {now_ms}"
        );
        let later = merge_record(&out, &tombstone).merged;
        assert!(!later.tombstone);
        for name in ["k", "untouched"] {
            assert_eq!(later.fields[name].value, merged.fields[name].value);
        }
    }
}

/// The merged tombstone can be later than the one the veto names (a foreign
/// writer's may carry `last_mod_ms` past `tombstoned_at_ms`). The kept record
/// is clocked past the later of the two.
#[test]
fn keep_local_outlasts_a_merged_tombstone_later_than_the_vetoed_one() {
    let deleted_ms = DISK_TOMBSTONE_AT_MS + 100;
    let tombstoned = Record {
        tombstoned_at_ms: DISK_TOMBSTONE_AT_MS,
        ..tombstone_of(1, deleted_ms)
    };
    let out = kept(&rec_with_field(100, "kept"), tombstoned, deleted_ms);
    assert!(!out.tombstone);
    assert_eq!(
        (out.last_mod_ms, out.tombstoned_at_ms),
        (deleted_ms + 1, deleted_ms)
    );
}

/// `AcceptTombstone` is a no-op: the merged set already holds the
/// tombstoned record (the merge wrote the death clock), and the
/// decision just records caller assent.
#[test]
fn accept_tombstone_is_noop() {
    let tombstoned = tombstone_of(1, DISK_TOMBSTONE_AT_MS);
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
