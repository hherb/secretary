//! Record-level tombstone veto detection for [`super::prepare_merge`]
//! (moved verbatim from `prepare.rs`, #777).

use crate::sync::draft::{BlockId, RecordTombstoneVeto};
use crate::vault::conflict::clamp_death_clock;
use crate::vault::record::Record;

/// Pure-function veto check: given the local (canonical) record and
/// the per-copy peer records that share its `record_uuid`, return a
/// [`RecordTombstoneVeto`] iff any peer copy would tombstone the
/// record at a timestamp strictly later than the local `last_mod_ms`,
/// AND the local copy is still live (`!local.tombstone`).
///
/// **Which timestamp:** the death clock the merge reads off the
/// tombstone (`clamp_death_clock`: its `last_mod_ms`), not its raw
/// `tombstoned_at_ms`. A well-formed tombstone has the two equal
/// (crypto-design §11.5), but record decode does not check that.
/// Reading the raw value let a tombstone whose `tombstoned_at_ms`
/// trails its `last_mod_ms` delete a record without a veto, and
/// offered one for a tombstone the merge had decided against (#1026).
///
/// An adopting fold reads no record clock at all: it takes the
/// dominating copy's plaintext whole. The veto there still compares
/// `last_mod_ms`, so a tombstone stamped at or before the local edit
/// deletes the record with no veto, as one from a device whose clock
/// runs behind always has.
///
/// **Why "strictly later":** equality is the C.1.1a §11.3
/// staleness-filter boundary — a tombstone observed AT the same
/// instant as the local edit applies under LWW without needing user
/// veto. Strict-later is the "peer saw my live edit, then deleted,
/// while I made a newer edit they haven't seen yet" case the user
/// must adjudicate.
///
/// When multiple peers tombstone after the local edit, the returned
/// veto carries the *latest* peer's death clock and the best-effort
/// device uuid attached to it. On tied death clocks the
/// lexicographically smallest `device_uuid` wins — the tie-break is
/// intrinsic so the result is independent of the iteration order the
/// caller passes peers in. Tests assert there's at most one canonical
/// peer for the same `record_uuid` in a well-formed bundle (each copy
/// must be signed by the canonical owner identity — an attacker
/// forging multiple copies cannot bypass the design).
///
/// **Pure:** borrows all inputs, allocates only the returned
/// [`RecordTombstoneVeto`] (which `clone()`s `local` so the caller
/// retains ownership).
///
/// # Caller-side invariants (not enforced here)
///
/// - All peers in `remote_per_copy` are expected to share
///   `local.record_uuid`. Peers with a different `record_uuid` are
///   compared timestamps-only and would still trigger a veto, but
///   that would be a [`super::prepare_merge`]-side correctness bug rather
///   than this helper's concern.
/// - `block_id` is forwarded into the returned veto unchanged.
#[must_use]
pub(crate) fn tombstone_veto_set(
    local: &Record,
    block_id: BlockId,
    remote_per_copy: &[&Record],
) -> Option<RecordTombstoneVeto> {
    if local.tombstone {
        return None;
    }
    let mut latest: Option<(u64, [u8; 16])> = None;
    for peer in remote_per_copy {
        if !peer.tombstone {
            continue;
        }
        let death_ms = clamp_death_clock(peer);
        if death_ms > local.last_mod_ms {
            let cand = (death_ms, last_modifier_device(peer).unwrap_or([0u8; 16]));
            // Strict-greater timestamp wins; on ties the lexicographically
            // smaller device_uuid wins. Order-independent.
            latest = Some(match latest {
                Some(prev) if prev.0 > cand.0 => prev,
                Some(prev) if prev.0 == cand.0 && prev.1 <= cand.1 => prev,
                _ => cand,
            });
        }
    }
    latest.map(|(at_ms, device)| RecordTombstoneVeto {
        record_id: local.record_uuid,
        block_id,
        local_state: local.clone(),
        disk_tombstone_at_ms: at_ms,
        disk_tombstoner_device: device,
    })
}

/// Best-effort recovery of the device uuid that performed the last
/// modification on a record. Records don't carry a record-level
/// `device_uuid`; the per-field `device_uuid` of the field with the
/// highest `last_mod` is the closest available signal. Tombstoned
/// records with empty `fields` return `None`; callers fall back to a
/// sentinel (the all-zero uuid).
fn last_modifier_device(record: &Record) -> Option<[u8; 16]> {
    record
        .fields
        .values()
        .max_by_key(|f| f.last_mod)
        .map(|f| f.device_uuid)
}
