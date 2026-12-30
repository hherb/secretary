//! The clock rules a LIVE write to a record owes the merge
//! (`docs/crypto-design.md` §11.3), and [`resurrect`], the write that brings a
//! tombstoned record back.
//!
//! They sit beside the merge so that the staleness filter and the writers that
//! have to clear it cannot drift onto two readings of one rule.

use super::super::record::Record;

/// Whether core's merge keeps a field last written at `last_mod` in a live
/// record whose death clock is `death_clock`: the staleness filter of
/// crypto-design §11.3, plus a sentinel §11.3 does not state (#1007): a death
/// clock of 0 means the record was never tombstoned (vault-format §6.3), so
/// every field is alive, even one at `last_mod = 0`, which keeps
/// `merge(a, a) == a` for such a record.
/// [`merge_record`](super::merge_record) filters with this function.
pub fn alive_under(last_mod: u64, death_clock: u64) -> bool {
    death_clock == 0 || last_mod > death_clock
}

/// The death clock a live write to `record` has to clear. For a tombstoned
/// record core's merge reads it off `last_mod_ms`, whatever
/// `tombstoned_at_ms` claims (`clamp_death_clock` in `record.rs`), and the
/// write also keeps `tombstoned_at_ms`, so it is the larger of the two. A
/// well-formed tombstone has them equal (crypto-design §11.5); record decode
/// does not check that, so a foreign writer's may not.
pub fn death_clock_of(record: &Record) -> u64 {
    if record.tombstone {
        record.tombstoned_at_ms.max(record.last_mod_ms)
    } else {
        record.tombstoned_at_ms
    }
}

/// The clock a live write to a record with death clock `death_clock` carries:
/// `now_ms`, or one past the death clock when `now_ms` is not already after
/// it. crypto-design §11.3 defines a resurrection as a live edit at
/// `T_r > tombstoned_at_ms`, and the death clock is the DELETING device's wall
/// clock, so a correct clock here can still read at or behind it. A write
/// stamped raw would then lose its fields to the staleness filter and the
/// whole record to the peer's tombstone, with no error. A death clock of 0
/// (never tombstoned) leaves `now_ms` alone. Nothing clears a death clock of
/// `u64::MAX`.
pub fn live_write_clock(now_ms: u64, death_clock: u64) -> u64 {
    if death_clock == 0 {
        now_ms
    } else {
        now_ms.max(death_clock.saturating_add(1))
    }
}

/// Make `record` live as `device_uuid`'s write at `now_ms`, with no I/O: a
/// resurrection in crypto-design §11.3's sense, shared by the bridge's record
/// restore and the sync commit's keep-local decision.
///
/// The write is clocked past the record's death clock ([`live_write_clock`]
/// over [`death_clock_of`]), and that clock becomes `last_mod_ms`.
/// `tombstoned_at_ms` is PRESERVED. A tombstone may keep the record's fields
/// (the bridge's does, so it stays resurrectable), but leaves their clocks at
/// or before the death clock, where core's merge treats them as dead
/// (crypto-design §11.3's staleness filter). So every such field is re-clocked
/// to the write and attributed to `device_uuid`; clearing the flag alone gives
/// a record that reads back whole locally and loses those fields on its first
/// merge, even with itself. Values and field-level `unknown` are untouched.
///
/// A field already alive under the death clock keeps its clock and author. A
/// well-formed tombstone has none (§11.5: its death clock is at or after
/// every field's `last_mod`), so in practice every field is re-clocked; the
/// exception is a delete stamped behind a field's clock, by a device whose
/// clock runs behind the one that wrote the field.
///
/// The keep-local decision also calls this on a record that is already live
/// but not past the death clock in full; there, fields written after the
/// deletion are common, and they keep their clocks.
pub fn resurrect(record: &mut Record, device_uuid: [u8; 16], now_ms: u64) {
    let death_clock = death_clock_of(record);
    let write_ms = live_write_clock(now_ms, death_clock);
    record.tombstone = false;
    record.last_mod_ms = write_ms;
    // tombstoned_at_ms intentionally PRESERVED.
    for field in record.fields.values_mut() {
        if !alive_under(field.last_mod, death_clock) {
            field.last_mod = write_ms;
            field.device_uuid = device_uuid;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    use super::super::merge_record;
    use crate::crypto::secret::SecretString;
    use crate::vault::record::{RecordField, RecordFieldValue, UnknownValue};

    const DEVICE_UUID: [u8; 16] = [0x07; 16];
    /// A second device, so a re-clocked field's attribution is observable.
    const RESURRECTING_DEVICE_UUID: [u8; 16] = [0x09; 16];

    const DEATH_MS: u64 = 2_000;

    fn field(last_mod: u64) -> RecordField {
        RecordField {
            value: RecordFieldValue::Text(SecretString::from("v")),
            last_mod,
            device_uuid: DEVICE_UUID,
            unknown: BTreeMap::from([(
                "x_fld".to_string(),
                UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical cbor unknown"),
            )]),
        }
    }

    /// A record deleted at `DEATH_MS` holding `fields`, fields kept as
    /// the bridge's `tombstone_record` leaves them.
    fn tombstoned(fields: &[(&str, u64)]) -> Record {
        Record {
            record_uuid: [0x54; 16],
            record_type: "login".to_string(),
            fields: fields
                .iter()
                .map(|(name, last_mod)| (name.to_string(), field(*last_mod)))
                .collect(),
            tags: vec![],
            created_at_ms: 1_000,
            last_mod_ms: DEATH_MS,
            tombstone: true,
            tombstoned_at_ms: DEATH_MS,
            unknown: BTreeMap::new(),
        }
    }

    fn field_names(record: &Record) -> Vec<&str> {
        record.fields.keys().map(String::as_str).collect()
    }

    /// #769: only the fields the merge would drop are re-clocked. One written
    /// before the death clock and one written AT it (the filter is `<=`) move
    /// to the resurrecting write; one already alive (a delete stamped behind
    /// the field's clock) keeps its clock and author, so the undelete cannot
    /// win a field-level race it has no part in. The merge then keeps all
    /// three.
    #[test]
    fn resurrect_reclocks_exactly_the_fields_a_merge_would_drop() {
        const ALIVE_MS: u64 = 2_500;
        const NOW_MS: u64 = 3_000;
        let mut record = tombstoned(&[("stale", 1_000), ("edge", DEATH_MS), ("alive", ALIVE_MS)]);

        resurrect(&mut record, RESURRECTING_DEVICE_UUID, NOW_MS);

        assert!(!record.tombstone);
        assert_eq!(record.last_mod_ms, NOW_MS);
        assert_eq!(record.tombstoned_at_ms, DEATH_MS, "death clock PRESERVED");
        for name in ["stale", "edge"] {
            let f = &record.fields[name];
            assert_eq!(
                (f.last_mod, f.device_uuid),
                (NOW_MS, RESURRECTING_DEVICE_UUID),
                "{name}"
            );
        }
        let alive = &record.fields["alive"];
        assert_eq!((alive.last_mod, alive.device_uuid), (ALIVE_MS, DEVICE_UUID));
        assert!(record
            .fields
            .values()
            .all(|f| f.unknown.contains_key("x_fld")));
        assert_eq!(
            field_names(&merge_record(&record, &record).merged),
            ["alive", "edge", "stale"],
            "a merge must keep every field of the resurrected record"
        );
    }

    /// The death clock is the DELETING device's wall clock, so the restoring
    /// device's can read at or behind it with no clock ever going backwards.
    /// The restore is then clocked one past the death clock: stamped raw, its
    /// fields would still be dead to the merge and the peer's tombstone would
    /// win. Checked against the two copies a peer can hold, in both merge
    /// orders: the tombstone the restore answers (the restore wins, fields
    /// kept) and a delete made after it (the delete wins).
    #[test]
    fn a_restore_from_a_clock_at_or_behind_the_death_clock_still_survives_a_merge() {
        for now_ms in [DEATH_MS, 1_500] {
            let peer_tombstone = tombstoned(&[("stale", 1_000), ("edge", DEATH_MS)]);
            let mut restored = tombstoned(&[("stale", 1_000), ("edge", DEATH_MS)]);

            resurrect(&mut restored, RESURRECTING_DEVICE_UUID, now_ms);

            assert_eq!(restored.last_mod_ms, DEATH_MS + 1, "now_ms = {now_ms}");
            assert_eq!(restored.tombstoned_at_ms, DEATH_MS);
            assert!(restored
                .fields
                .values()
                .all(|f| f.last_mod == DEATH_MS + 1 && f.device_uuid == RESURRECTING_DEVICE_UUID));

            let mut later_delete = peer_tombstone.clone();
            later_delete.last_mod_ms = DEATH_MS + 2;
            later_delete.tombstoned_at_ms = DEATH_MS + 2;
            for (l, r) in [(&restored, &peer_tombstone), (&peer_tombstone, &restored)] {
                let merged = merge_record(l, r).merged;
                assert!(!merged.tombstone, "the restore wins (now_ms = {now_ms})");
                assert_eq!(field_names(&merged), ["edge", "stale"]);
            }
            for (l, r) in [(&restored, &later_delete), (&later_delete, &restored)] {
                assert!(
                    merge_record(l, r).merged.tombstone,
                    "a delete after the restore still wins (now_ms = {now_ms})"
                );
            }
        }
    }

    /// A tombstone whose `tombstoned_at_ms` trails its `last_mod_ms` (no
    /// shipped writer makes one, but decode accepts it). Core reads the death
    /// clock of a tombstoned record off `last_mod_ms`, so that is the clock
    /// the restore has to clear, or the peer's copy of the tombstone would
    /// drop the fields.
    #[test]
    fn a_restore_clears_the_death_clock_core_reads_off_a_malformed_tombstone() {
        let mut peer_tombstone = tombstoned(&[("stale", 1_000)]);
        peer_tombstone.tombstoned_at_ms = 0;
        let mut restored = peer_tombstone.clone();

        resurrect(&mut restored, RESURRECTING_DEVICE_UUID, 3_000);

        assert_eq!(restored.fields["stale"].last_mod, 3_000);
        let merged = merge_record(&restored, &peer_tombstone).merged;
        assert!(!merged.tombstone);
        assert_eq!(field_names(&merged), ["stale"]);
    }

    /// The two clock rules at their edges. `alive_under(0, 0)` is core's
    /// never-tombstoned sentinel, which keeps an epoch-0 field.
    #[test]
    fn the_clock_rules_at_their_edges() {
        assert!(alive_under(0, 0));
        assert!(!alive_under(0, 1));
        assert!(!alive_under(5, 5));
        assert!(alive_under(6, 5));

        assert_eq!(live_write_clock(0, 0), 0, "never tombstoned: untouched");
        assert_eq!(live_write_clock(9, 5), 9, "already after the death clock");
        assert_eq!(live_write_clock(5, 5), 6);
        assert_eq!(live_write_clock(1, 5), 6);
        assert_eq!(live_write_clock(1, u64::MAX), u64::MAX, "no overflow");
    }

    /// A tombstone whose two clocks disagree (no shipped writer makes one,
    /// but decode accepts it): core reads its death clock off `last_mod_ms`,
    /// so a field at or before that is dead whatever `tombstoned_at_ms` says.
    #[test]
    fn a_tombstoned_records_death_clock_is_the_later_of_its_two_clocks() {
        const LATER_MS: u64 = 2_500;
        let mut p = tombstoned(&[]);
        p.tombstone = false;
        p.last_mod_ms = LATER_MS;
        assert_eq!(death_clock_of(&p), DEATH_MS, "a live record: as stored");
        p.tombstone = true;
        p.tombstoned_at_ms = 0;
        assert_eq!(death_clock_of(&p), LATER_MS);
        p.tombstoned_at_ms = LATER_MS + 1;
        assert_eq!(death_clock_of(&p), LATER_MS + 1);
    }
}
