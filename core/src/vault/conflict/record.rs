//! Per-record merge (`docs/crypto-design.md` §11.1, §11.3).

use std::collections::BTreeMap;

use super::super::record::{Record, RecordField};
use super::unknown::merge_unknown_map;

mod rules;

use rules::{merge_fields_with_staleness, merge_record_type, merge_tags};

/// A field where both sides held the field with differing values, and
/// the LWW resolution picked one. Surfaced as informational metadata so
/// a UI can offer the user explicit conflict resolution; the persisted
/// record in [`MergedRecord::merged`] always carries the LWW winner.
///
/// A [`FieldCollision`] is **not** serialised to disk in suite v1 — it
/// is a Rust API affordance only (`docs/crypto-design.md` §11.4).
#[derive(Debug, Clone, PartialEq)]
pub struct FieldCollision {
    /// The colliding field's name within its parent record.
    pub field_name: String,
    /// The LWW winner — also the value persisted in
    /// [`MergedRecord::merged`]'s `fields` map under `field_name`.
    pub winner: RecordField,
    /// The LWW loser — same `field_name`, different `value`. Preserved
    /// here so a UI can offer the user a choice between the two values.
    pub loser: RecordField,
}

/// The result of merging two [`Record`]s with the same `record_uuid`
/// per `docs/crypto-design.md` §11.
///
/// `merged` is the LWW-resolved record that an implementation persists.
/// `collisions` is an informational list of fields where both sides
/// held differing values — sorted ascending by `field_name` so the
/// equality `merge(a, b) == merge(b, a)` holds bit-identically.
///
/// A "concurrent value collision" (per §11.4) does **not** propagate
/// across multiple merges: once `merged` is persisted, downstream
/// merges see only the LWW winner, so `collisions` is meaningful only
/// for the current pairwise merge step. Associativity holds on
/// `.merged`; `.collisions` is a per-step informational view.
#[derive(Debug, Clone, PartialEq)]
pub struct MergedRecord {
    /// LWW-resolved record per §11. Persisted as-is.
    pub merged: Record,
    /// Informational list of collisions detected during this merge.
    /// Sorted ascending by `field_name`. Empty when no fields held
    /// differing values across the two sides.
    ///
    /// **Interaction with the §11.3 staleness filter.** A field is
    /// reported only when both sides held the field with differing
    /// values *and* the LWW winner survived the staleness filter
    /// (i.e., its `last_mod > merged.tombstoned_at_ms`, or the
    /// merged record's death clock is zero). A field whose LWW
    /// winner would have been dropped by the filter is omitted from
    /// `collisions` rather than reported as a "phantom collision":
    /// the merged record carries no value for that field, so a UI
    /// has nothing to surface to the user. This is intentional —
    /// stale collisions belong to a deleted prior life of the
    /// record and are not a live conflict.
    pub collisions: Vec<FieldCollision>,
}

/// Merge two records with the same `record_uuid` per §11.
///
/// **Precondition** (caller responsibility, not asserted at runtime):
/// `local.record_uuid == remote.record_uuid`. Calling with mismatched
/// UUIDs produces a nonsensical result;
/// [`merge_block`](super::merge_block) iterates by UUID and so never
/// violates this.
///
/// **Idempotence precondition.** `merge(a, a) == a` holds bit-
/// identically only when `a` satisfies the §11.5 well-formedness
/// invariants: tags sorted+deduped; `last_mod_ms ≥ max(field.last_mod)`;
/// `tombstoned_at_ms ≤ last_mod_ms`; equality between
/// `tombstoned_at_ms` and `last_mod_ms` when `tombstone == true`;
/// `fields` empty when `tombstone == true`. Inputs that violate any
/// of these are still merged to a deterministic well-formed result
/// (the merge canonicalises opportunistically — see the defensive
/// clamp below for the death-clock invariant), but `merge(a, a)` may
/// produce a strictly *more* canonical record than `a` itself.
///
/// **Defense against malformed inputs.** A hostile sync peer could
/// in principle hand us a record violating §11.5's
/// `tombstoned_at_ms ≤ last_mod_ms` invariant in either direction:
///
/// * Tombstoned with `tombstoned_at_ms < last_mod_ms` (e.g.,
///   `tombstone = true, tombstoned_at_ms = 0`) — would suppress the
///   death clock's advance and let pre-tombstone stale fields slip
///   through the §11.3 staleness filter on a third replica.
/// * Live with `tombstoned_at_ms > last_mod_ms` — would inflate the
///   merged death clock and drop legitimate fields on the honest
///   side. With `tombstoned_at_ms = u64::MAX`, the merged death
///   clock would clamp every field with `last_mod < u64::MAX`,
///   wiping the merged record's fields while keeping it live —
///   a deniable data-loss attack.
///
/// To defend against both, [`merge_record`] canonicalises each
/// input's `tombstoned_at_ms` per §11.5 before computing the
/// lattice join: tombstoned inputs are forced to
/// `tombstoned_at_ms == last_mod_ms`, live inputs are clamped to
/// `tombstoned_at_ms ≤ last_mod_ms`. On well-formed inputs (where
/// the invariant already holds) the clamp is a no-op. See
/// `clamp_death_clock` for the helper.
///
/// Pure function. Total over all `Record` pairs that share a
/// `record_uuid`: returns a complete [`MergedRecord`] with no error
/// path.
pub fn merge_record(local: &Record, remote: &Record) -> MergedRecord {
    let tombstone_outcome = decide_tombstone(local, remote);
    let tombstone = matches!(
        tombstone_outcome,
        TombstoneOutcome::BothTombstoned
            | TombstoneOutcome::LocalTombstoneWins
            | TombstoneOutcome::RemoteTombstoneWins
    );

    // Defensive clamp: enforce the §11.5 invariants
    // `tombstoned_at_ms ≤ last_mod_ms` (always) and
    // `tombstone == true ⇒ tombstoned_at_ms == last_mod_ms` on each
    // input before the lattice join. Two malformations to defend
    // against:
    //
    // * Tombstoned input with `tombstoned_at_ms < last_mod_ms`
    //   (e.g., `tombstone = true, tombstoned_at_ms = 0`): would
    //   suppress the death clock's advance, letting pre-tombstone
    //   stale fields slip through the §11.3 staleness filter.
    // * Live input with `tombstoned_at_ms > last_mod_ms`: would inflate
    //   the merged death clock, dropping legitimate fields on the
    //   honest side. With `tombstoned_at_ms = u64::MAX` the merged
    //   death clock would clamp every field with `last_mod < u64::MAX`,
    //   wiping the merged record's fields while keeping it live —
    //   a deniable data-loss attack from a hostile sync peer.
    //
    // The clamp restores `tombstoned_at_ms ≤ last_mod_ms` (and
    // equality on tombstoned inputs) as a precondition of the join.
    // No-op on well-formed inputs.
    let local_tombstoned_at_ms = clamp_death_clock(local);
    let remote_tombstoned_at_ms = clamp_death_clock(remote);
    // The death clock — `merged.tombstoned_at_ms` per §11.3. Lattice
    // join on `max`: itself a CRDT (commutative, associative,
    // idempotent), so propagation is correct independent of the
    // staleness filter below.
    let merged_tombstoned_at_ms = local_tombstoned_at_ms.max(remote_tombstoned_at_ms);

    let (merged_fields, collisions) = if tombstone {
        // §11.3: a tombstoned merged record carries empty `fields`
        // regardless of either input's `fields` (which may be
        // non-empty per §6.3's "kept-for-undelete" allowance — the
        // staleness filter would clear them anyway, so we short-circuit
        // here for clarity).
        (BTreeMap::new(), Vec::new())
    } else {
        // §11.3 staleness filter, applied uniformly to the field
        // union: a field with `last_mod ≤ merged_tombstoned_at_ms`
        // was edited at or before an observed tombstone and is dead.
        // This is what makes the merge associative under arbitrary
        // tombstone histories.
        merge_fields_with_staleness(&local.fields, &remote.fields, merged_tombstoned_at_ms)
    };

    // §11.3 identity-metadata override: on the tombstoning-wins
    // outcomes, the merged record's `record_type` / `tags` come
    // wholesale from the tombstoning side. The override exists so a UI
    // surfacing a tombstoned record (trash bin, undelete prompt, audit
    // log) reflects the deleter's view of the record — not a concurrent
    // edit they never saw, and not an adversarial sync peer's
    // same-millisecond identity flip. For every other outcome
    // (BothLive, BothTombstoned, both `*Lost` outcomes), §11.1's
    // per-field rules apply via the helpers in `rules.rs`.
    //
    // Record-level `unknown` is NOT in the override (§11.3 carve-out).
    // §11.1 specifies a per-key lattice join (lex-larger canonical-CBOR
    // bytes, no `last_mod_ms` involvement), and a wholesale-take cannot
    // reproduce it: the override would discard the live side's keys
    // even when no collision exists, which breaks CRDT associativity
    // (a tombstone in one merge order swallows keys that a different
    // merge order — (live, live) first, then tombstone — preserves).
    // `unknown` is forward-compat metadata that v1 clients do not
    // render, so the "deleter's view" rationale is weaker than for
    // `tags`/`record_type`; v2 clients that need to capture identity
    // metadata at deletion time MUST add an explicit v2 field with
    // proper CRDT semantics, not rely on `unknown`.
    let merged_record_type = match tombstone_outcome {
        TombstoneOutcome::LocalTombstoneWins => local.record_type.clone(),
        TombstoneOutcome::RemoteTombstoneWins => remote.record_type.clone(),
        _ => merge_record_type(local, remote),
    };
    let merged_tags = merge_tags(local, remote, tombstone_outcome);
    let merged_unknown = merge_unknown_map(&local.unknown, &remote.unknown);

    MergedRecord {
        merged: Record {
            record_uuid: local.record_uuid,
            record_type: merged_record_type,
            fields: merged_fields,
            tags: merged_tags,
            created_at_ms: local.created_at_ms.min(remote.created_at_ms),
            last_mod_ms: local.last_mod_ms.max(remote.last_mod_ms),
            tombstone,
            tombstoned_at_ms: merged_tombstoned_at_ms,
            unknown: merged_unknown,
        },
        collisions,
    }
}

/// Outcome of the tombstone tie-break per §11.3. Captures who "won" so
/// downstream metadata picks (specifically `tags` per §11.3) can route
/// to the right side.
#[derive(Debug, Clone, Copy)]
enum TombstoneOutcome {
    /// Both sides live. Merged record is live; `tags` follow §11.1.
    BothLive,
    /// Both sides tombstoned. Merged record is tombstoned; `tags`
    /// follow §11.1 (greater `last_mod_ms` wins, set union on tie).
    BothTombstoned,
    /// Local is tombstoned, remote is live, and tombstone wins
    /// (`T_d ≥ T_l`). Merged record is tombstoned; `tags = local.tags`.
    LocalTombstoneWins,
    /// Mirror of [`Self::LocalTombstoneWins`].
    RemoteTombstoneWins,
    /// Local is tombstoned, remote is live, and **live** wins
    /// (`T_d < T_l`): the tombstone has been resurrected by a later
    /// edit on `remote`. Merged record is live; `tags = remote.tags`.
    LocalTombstoneLost,
    /// Mirror of [`Self::LocalTombstoneLost`].
    RemoteTombstoneLost,
}

/// Canonicalise a record's `tombstoned_at_ms` to the §11.5 invariant
/// before the lattice join in [`merge_record`].
///
/// Returns `tombstoned_at_ms` clamped to `[0, last_mod_ms]`. For
/// tombstoned inputs (`tombstone == true`), additionally enforces
/// equality with `last_mod_ms` per §11.5: a currently-tombstoned
/// record was tombstoned at its most recent edit. The two clamps
/// collapse to the same `last_mod_ms` value on tombstoned inputs.
///
/// This is the input-canonicalisation step the merge needs to be
/// total over malformed inputs without violating well-formedness on
/// the output. See [`merge_record`]'s "Defense against malformed
/// inputs" section for the threat-model rationale.
///
/// The sync veto calls it too, so that it asks about exactly the tombstones
/// the merge lets win (#1026).
pub(crate) fn clamp_death_clock(record: &Record) -> u64 {
    if record.tombstone {
        // §11.5: tombstone == true ⇒ tombstoned_at_ms == last_mod_ms.
        // The lattice-join semantics on the inputs reduce to picking
        // last_mod_ms regardless of whether the input claimed a
        // larger or smaller death clock.
        record.last_mod_ms
    } else {
        // §11.5: tombstoned_at_ms ≤ last_mod_ms always, even on live
        // records. A live record's death clock is the high-water
        // mark of every observed prior tombstone; the invariant
        // requires it lies in `[0, last_mod_ms]`.
        record.tombstoned_at_ms.min(record.last_mod_ms)
    }
}

fn decide_tombstone(local: &Record, remote: &Record) -> TombstoneOutcome {
    match (local.tombstone, remote.tombstone) {
        (false, false) => TombstoneOutcome::BothLive,
        (true, true) => TombstoneOutcome::BothTombstoned,
        (true, false) => {
            // §11.3: tombstone wins iff T_d ≥ T_l.
            if local.last_mod_ms >= remote.last_mod_ms {
                TombstoneOutcome::LocalTombstoneWins
            } else {
                TombstoneOutcome::LocalTombstoneLost
            }
        }
        (false, true) => {
            if remote.last_mod_ms >= local.last_mod_ms {
                TombstoneOutcome::RemoteTombstoneWins
            } else {
                TombstoneOutcome::RemoteTombstoneLost
            }
        }
    }
}

#[cfg(test)]
mod tests;
