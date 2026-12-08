//! The per-attribute rules [`merge_record`](super::merge_record) applies:
//! per-field LWW with the §11.3 staleness filter, `record_type` LWW and the
//! `tags` merge.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::super::super::record::{Record, RecordField, RecordFieldValue};
use super::{FieldCollision, TombstoneOutcome};

/// Per-field LWW with §11.3 staleness filter applied uniformly.
///
/// Per-field LWW per the §11 pseudocode: greater `last_mod` wins; on
/// `last_mod` tie, **smaller** `device_uuid` wins (matches the
/// pseudocode `lf.device_uuid < rf.device_uuid` predicate). On a full
/// tie (`last_mod` AND `device_uuid` both equal but `value` differs)
/// the merge picks the side with the lex-larger byte representation
/// of `(value-variant-tag, value-bytes)` — a pathological corner-case
/// rule purely to keep the merge total and deterministic.
///
/// **Staleness filter (§11.3).** Any field with
/// `field.last_mod ≤ death_clock` was edited at or before an observed
/// tombstone and is dropped from the merged record. The filter
/// applies uniformly, before LWW evaluation: a side's field that is
/// stale on its own does not participate in collision detection. The
/// filter is what makes the merge associative under arbitrary
/// tombstone histories — a field that survives a tombstone in one
/// merge ordering survives it in every other ordering, because the
/// death clock propagates across merges via `max`.
pub(super) fn merge_fields_with_staleness(
    l: &BTreeMap<String, RecordField>,
    r: &BTreeMap<String, RecordField>,
    death_clock: u64,
) -> (BTreeMap<String, RecordField>, Vec<FieldCollision>) {
    let mut out: BTreeMap<String, RecordField> = BTreeMap::new();
    let mut collisions: Vec<FieldCollision> = Vec::new();

    let all_keys: BTreeSet<&String> = l.keys().chain(r.keys()).collect();
    for key in all_keys {
        // `tombstoned_at_ms = 0` is the sentinel for "this record has
        // never been part of a tombstone observation" — there is no
        // before-tombstone era to filter against. With no death-clock
        // event, every present field is alive regardless of `last_mod`
        // (including `last_mod = 0`, which keeps `merge(a, a) == a`
        // idempotent on records carrying epoch-0 timestamps).
        let alive = |f: &&RecordField| death_clock == 0 || f.last_mod > death_clock;
        let lf = l.get(key).filter(alive);
        let rf = r.get(key).filter(alive);
        match (lf, rf) {
            (None, None) => {
                // Both absent or both stale. Nothing alive to keep.
            }
            (Some(lf), None) => {
                out.insert(key.clone(), lf.clone());
            }
            (None, Some(rf)) => {
                out.insert(key.clone(), rf.clone());
            }
            (Some(lf), Some(rf)) => {
                if lww_picks_local(lf, rf) {
                    if lf.value != rf.value {
                        collisions.push(FieldCollision {
                            field_name: key.clone(),
                            winner: lf.clone(),
                            loser: rf.clone(),
                        });
                    }
                    out.insert(key.clone(), lf.clone());
                } else {
                    if lf.value != rf.value {
                        collisions.push(FieldCollision {
                            field_name: key.clone(),
                            winner: rf.clone(),
                            loser: lf.clone(),
                        });
                    }
                    out.insert(key.clone(), rf.clone());
                }
            }
        }
    }

    // The BTreeSet iteration is already sorted, so collisions are in
    // ascending field_name order without an explicit sort.
    (out, collisions)
}

/// True when the per-field LWW picks the local side over the remote
/// side, per the §11 pseudocode rule.
fn lww_picks_local(l: &RecordField, r: &RecordField) -> bool {
    match l.last_mod.cmp(&r.last_mod) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => match l.device_uuid.cmp(&r.device_uuid) {
            // Smaller device_uuid wins per the §11 pseudocode (`lf if
            // lf.device_uuid < rf.device_uuid else rf`).
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => {
                // Full tie. Lex-larger value bytes wins (deterministic
                // corner-case rule; see merge_fields_with_staleness docs).
                value_lex_cmp(&l.value, &r.value) != Ordering::Less
            }
        },
    }
}

/// Compute the lex-comparison bytes for a [`RecordFieldValue`].
///
/// Prefixes a one-byte variant tag (`0x00` for `Text`, `0x01` for
/// `Bytes`) so the same string-vs-bytes content cannot accidentally
/// compare equal across the two variants.
///
/// Compares IN PLACE through the zeroize-typed wrappers rather than
/// materialising the two values into plain `Vec<u8>`s: an earlier version
/// copied every tied field's decrypted content into un-wiped heap buffers on
/// each LWW tie (memory-hygiene audit VL-6). The ordering is identical to
/// comparing the old prefixed encodings: the tag decides first (`Text` <
/// `Bytes`), then the raw content bytes lexicographically.
fn value_lex_cmp(a: &RecordFieldValue, b: &RecordFieldValue) -> Ordering {
    match (a, b) {
        (RecordFieldValue::Text(x), RecordFieldValue::Text(y)) => {
            x.expose().as_bytes().cmp(y.expose().as_bytes())
        }
        (RecordFieldValue::Bytes(x), RecordFieldValue::Bytes(y)) => x.expose().cmp(y.expose()),
        (RecordFieldValue::Text(_), RecordFieldValue::Bytes(_)) => Ordering::Less,
        (RecordFieldValue::Bytes(_), RecordFieldValue::Text(_)) => Ordering::Greater,
    }
}

/// `record_type` LWW per §11.1: greater `last_mod_ms` wins; on tie,
/// lex-larger UTF-8 byte string wins.
pub(super) fn merge_record_type(l: &Record, r: &Record) -> String {
    match l.last_mod_ms.cmp(&r.last_mod_ms) {
        Ordering::Greater => l.record_type.clone(),
        Ordering::Less => r.record_type.clone(),
        Ordering::Equal => {
            if l.record_type.as_bytes() >= r.record_type.as_bytes() {
                l.record_type.clone()
            } else {
                r.record_type.clone()
            }
        }
    }
}

/// `tags` merge per §11.1 with the §11.3 mixed-tombstone override:
/// greater `last_mod_ms` wins; on tie, the **set union** of both sides
/// is taken EXCEPT when one side is tombstoned and the other live, in
/// which case the tombstoning side's tags win (§11.3 override).
///
/// Output is always sorted+deduped (§11.5 well-formedness invariant).
/// Even on the LWW-clone branches, the merge canonicalises the chosen
/// side's tags on output so that `merge_record(merged, merged)` is a
/// fixed point — independent of whether the chosen side's tags were
/// already canonical. Without this canonicalisation, a record carrying
/// non-canonical tags through an LWW-clone branch would re-order under
/// self-merge (the tie path's `BTreeSet` would canonicalise then),
/// breaking idempotence on the merge output and the
/// "canonicalises opportunistically" claim of §11.5.
///
/// Routing the chosen side through `BTreeSet` canonicalises **both
/// order and multiplicity** — duplicate tags on the source side are
/// dropped, not just reordered. This is correct per §11.5
/// (`tags` is a set, not a multiset), but is a stronger output
/// guarantee than the pre-fix wholesale clone, and is required for the
/// fixed-point check: a duplicate tag would survive self-merge under a
/// raw clone and break idempotence even with order canonicalisation.
///
/// Property L (`crdt_merge_record_well_formed_under_arbitrary_inputs`
/// in `core/tests/proptest.rs`) is the regression guard: it asserts
/// `merge_record(merged, merged) == merged` over arbitrary
/// (non-canonicalised) inputs and would fail if a future refactor
/// dropped either canonicalisation step on the LWW-clone branches.
pub(super) fn merge_tags(l: &Record, r: &Record, outcome: TombstoneOutcome) -> Vec<String> {
    let source: &[String] = match outcome {
        TombstoneOutcome::LocalTombstoneWins | TombstoneOutcome::RemoteTombstoneLost => &l.tags,
        TombstoneOutcome::RemoteTombstoneWins | TombstoneOutcome::LocalTombstoneLost => &r.tags,
        TombstoneOutcome::BothLive | TombstoneOutcome::BothTombstoned => {
            match l.last_mod_ms.cmp(&r.last_mod_ms) {
                Ordering::Greater => &l.tags,
                Ordering::Less => &r.tags,
                Ordering::Equal => {
                    // §11.1 set union of both sides on tie.
                    let set: BTreeSet<String> =
                        l.tags.iter().chain(r.tags.iter()).cloned().collect();
                    return set.into_iter().collect();
                }
            }
        }
    };
    // Canonicalise the chosen side's tags (sort + dedup) on output.
    let set: BTreeSet<String> = source.iter().cloned().collect();
    set.into_iter().collect()
}
