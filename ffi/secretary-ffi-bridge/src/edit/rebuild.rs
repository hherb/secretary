//! [`rebuild_record`]: the ONE place a caller's [`RecordContent`] becomes a
//! native [`Record`]. `edit_record`, `append_record` and the whole-block
//! `save_block` all build records here, so what an update carries forward
//! from the prior copy cannot drift between them (#766 was `save_block`
//! carrying forward nothing).

use std::collections::BTreeMap;

use secretary_core::vault::record::{Record, RecordField};

use super::RecordContent;

/// Whether core's merge keeps a field last written at `last_mod` in a live
/// record whose death clock is `death_clock`: the staleness filter of
/// crypto-design §11.3 as core implements it
/// (`core/src/vault/conflict/record/rules.rs`), including its sentinel that a
/// death clock of 0 means the record was never tombstoned. Shared so the two
/// bridge paths that must not write a dead field ([`rebuild_record`] and
/// `resurrect_record`) cannot drift onto two readings of the rule.
pub(super) fn alive_under(last_mod: u64, death_clock: u64) -> bool {
    death_clock == 0 || last_mod > death_clock
}

/// The death clock a live write to `record` has to clear. For a tombstoned
/// record core's merge reads it off `last_mod_ms`, whatever
/// `tombstoned_at_ms` claims (`clamp_death_clock` in
/// `core/src/vault/conflict/record.rs`), and the write also keeps
/// `tombstoned_at_ms`, so it is the larger of the two. Every tombstone this
/// bridge writes has them equal (crypto-design §11.5); record decode does not
/// check that, so a foreign writer's may not.
pub(super) fn death_clock_of(record: &Record) -> u64 {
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
pub(super) fn live_write_clock(now_ms: u64, death_clock: u64) -> u64 {
    if death_clock == 0 {
        now_ms
    } else {
        now_ms.max(death_clock.saturating_add(1))
    }
}

/// Build the record `record_uuid` from `content`, carrying forward from
/// `prior` (the record's current copy, if it has one) everything the caller
/// cannot see or did not change.
///
/// With `prior`: `created_at_ms`, `tombstoned_at_ms` (the death clock, so a
/// resurrection keeps it), the record-level `unknown`, and, per field
/// matched by name, the field's `unknown`. A field whose value is
/// byte-identical to the prior one also keeps its `last_mod` and
/// `device_uuid`: core's field merge is last-write-wins on `last_mod`, so
/// bumping an untouched field would let this copy clobber a concurrent edit
/// of that field on another device. That holds only for a field alive under
/// the prior death clock ([`death_clock_of`]): one whose clock is at or
/// before it is dead to the merge, so it is re-clocked like a changed one, or
/// a resurrected record would lose it on its next merge. A field absent from
/// `content` is dropped (the user removed it). The result is live. Its
/// `last_mod_ms` and every field it clocks carry [`live_write_clock`]:
/// `now_ms`, or one past the death clock when this device's clock is not
/// already after it.
///
/// Without `prior`: a fresh record, every clock `now_ms`, every `unknown`
/// empty, `tombstoned_at_ms = 0`.
pub(crate) fn rebuild_record(
    prior: Option<&Record>,
    record_uuid: [u8; 16],
    content: RecordContent,
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Record {
    let death = prior.map_or(0, death_clock_of);
    let write_ms = live_write_clock(now_ms, death);
    let mut fields: BTreeMap<String, RecordField> = BTreeMap::new();
    for f in content.fields {
        let value = f.value.into_core_value();
        let prior_field = prior.and_then(|p| p.fields.get(&f.name));
        // `RecordFieldValue`'s `==` is constant-time (its `SecretString` /
        // `SecretBytes` payloads compare via `subtle::ConstantTimeEq`), so the
        // unchanged-value gate adds no value-dependent timing side channel.
        // A clock at or before the death clock is one the merge treats as
        // dead (`conflict/record/rules.rs`'s staleness filter), so it is
        // never kept.
        let (last_mod, field_device_uuid, unknown) = match prior_field {
            Some(p) if p.value == value && alive_under(p.last_mod, death) => {
                (p.last_mod, p.device_uuid, p.unknown.clone())
            }
            Some(p) => (write_ms, device_uuid, p.unknown.clone()),
            None => (write_ms, device_uuid, BTreeMap::new()),
        };
        fields.insert(
            f.name,
            RecordField {
                value,
                last_mod,
                device_uuid: field_device_uuid,
                unknown,
            },
        );
    }
    Record {
        record_uuid,
        record_type: content.record_type,
        fields,
        tags: content.tags,
        created_at_ms: prior.map_or(now_ms, |p| p.created_at_ms),
        last_mod_ms: write_ms,
        tombstone: false,
        tombstoned_at_ms: prior.map_or(0, |p| p.tombstoned_at_ms),
        unknown: prior.map_or_else(BTreeMap::new, |p| p.unknown.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use secretary_core::crypto::secret::SecretString;
    use secretary_core::vault::conflict::merge_record;
    use secretary_core::vault::record::{RecordFieldValue, UnknownValue};

    use crate::save::input::{FieldInput, FieldInputValue};

    const PRIOR_DEVICE: [u8; 16] = [0x07; 16];
    const NOW_DEVICE: [u8; 16] = [0x09; 16];
    const PRIOR_MS: u64 = 1_000;
    const DEATH_MS: u64 = 1_500;
    /// A field clock after the death clock: the field was re-edited live.
    const ALIVE_MS: u64 = 1_800;
    const NOW_MS: u64 = 2_000;
    const UUID: [u8; 16] = [0x11; 16];

    fn content(fields: &[(&str, &str)]) -> RecordContent {
        RecordContent {
            record_type: "login".to_string(),
            tags: vec!["t".to_string()],
            fields: fields
                .iter()
                .map(|(n, v)| FieldInput {
                    name: n.to_string(),
                    value: FieldInputValue::Text(SecretString::from(*v)),
                })
                .collect(),
        }
    }

    fn unknown(key: &str) -> BTreeMap<String, UnknownValue> {
        let v = UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical cbor");
        BTreeMap::from([(key.to_string(), v)])
    }

    fn field(text: &str, last_mod: u64, key: &str) -> RecordField {
        RecordField {
            value: RecordFieldValue::Text(SecretString::from(text)),
            last_mod,
            device_uuid: PRIOR_DEVICE,
            unknown: unknown(key),
        }
    }

    /// A record deleted at `DEATH_MS` and since resurrected, every field
    /// edited after the death (so every field is alive under merge).
    fn prior() -> Record {
        let field = |text: &str, key: &str| field(text, ALIVE_MS, key);
        Record {
            record_uuid: UUID,
            record_type: "old".to_string(),
            fields: BTreeMap::from([
                ("same".to_string(), field("a", "x_same")),
                ("changed".to_string(), field("b", "x_changed")),
                ("dropped".to_string(), field("c", "x_dropped")),
            ]),
            tags: vec![],
            created_at_ms: PRIOR_MS,
            last_mod_ms: ALIVE_MS,
            tombstone: false,
            tombstoned_at_ms: DEATH_MS,
            unknown: unknown("x_rec"),
        }
    }

    #[test]
    fn without_a_prior_copy_the_record_is_fresh() {
        let r = rebuild_record(None, UUID, content(&[("f", "v")]), NOW_DEVICE, NOW_MS);
        assert_eq!(r.record_uuid, UUID);
        assert_eq!((r.created_at_ms, r.last_mod_ms), (NOW_MS, NOW_MS));
        assert!(!r.tombstone);
        assert_eq!(r.tombstoned_at_ms, 0);
        assert!(r.unknown.is_empty());
        let f = &r.fields["f"];
        assert_eq!((f.last_mod, f.device_uuid), (NOW_MS, NOW_DEVICE));
        assert!(f.unknown.is_empty());
        assert_eq!(r.tags, vec!["t".to_string()]);
    }

    #[test]
    fn with_a_prior_copy_the_hidden_state_is_carried_forward() {
        let p = prior();
        let r = rebuild_record(
            Some(&p),
            UUID,
            content(&[("same", "a"), ("changed", "B"), ("added", "n")]),
            NOW_DEVICE,
            NOW_MS,
        );
        assert_eq!(r.record_type, "login", "the caller's type wins");
        assert_eq!(r.created_at_ms, PRIOR_MS);
        assert_eq!(r.last_mod_ms, NOW_MS);
        assert!(!r.tombstone, "a saved record is live");
        assert_eq!(r.tombstoned_at_ms, DEATH_MS, "the death clock survives");
        assert!(r.unknown.contains_key("x_rec"));

        let same = &r.fields["same"];
        assert_eq!((same.last_mod, same.device_uuid), (ALIVE_MS, PRIOR_DEVICE));
        assert!(same.unknown.contains_key("x_same"));

        let changed = &r.fields["changed"];
        assert_eq!(
            (changed.last_mod, changed.device_uuid),
            (NOW_MS, NOW_DEVICE)
        );
        assert!(changed.unknown.contains_key("x_changed"));

        let added = &r.fields["added"];
        assert_eq!((added.last_mod, added.device_uuid), (NOW_MS, NOW_DEVICE));
        assert!(added.unknown.is_empty());

        assert!(
            !r.fields.contains_key("dropped"),
            "an omitted field is dropped"
        );
    }

    /// A field the merge would treat as dead (its clock at or before the
    /// death clock) must not keep that clock when the caller sends it back:
    /// kept, the next merge would drop the field from the live record.
    #[test]
    fn a_field_dead_under_the_death_clock_is_re_clocked_even_if_unchanged() {
        let mut p = prior();
        p.tombstone = true;
        p.last_mod_ms = DEATH_MS;
        p.fields = BTreeMap::from([
            ("stale".to_string(), field("a", PRIOR_MS, "x_stale")),
            ("edge".to_string(), field("b", DEATH_MS, "x_edge")),
        ]);
        let r = rebuild_record(
            Some(&p),
            UUID,
            content(&[("stale", "a"), ("edge", "b")]),
            NOW_DEVICE,
            NOW_MS,
        );
        assert_eq!(r.tombstoned_at_ms, DEATH_MS, "the death clock survives");
        for name in ["stale", "edge"] {
            let f = &r.fields[name];
            assert_eq!((f.last_mod, f.device_uuid), (NOW_MS, NOW_DEVICE), "{name}");
            assert!(f.unknown.contains_key(&format!("x_{name}")), "{name}");
        }
        let merged = merge_record(&r, &r).merged;
        assert_eq!(
            merged.fields.keys().collect::<Vec<_>>(),
            ["edge", "stale"],
            "a merge must keep every field the save wrote"
        );
    }

    /// The death clock is the deleting device's wall clock, so this device's
    /// can read at or behind it. A save stamped raw would then write fields
    /// the merge treats as dead; it is clocked one past the death clock
    /// instead, and a field already alive still keeps its own clock.
    #[test]
    fn a_save_from_a_clock_at_or_behind_the_death_clock_is_clocked_past_it() {
        for now_ms in [DEATH_MS, PRIOR_MS] {
            let r = rebuild_record(
                Some(&prior()),
                UUID,
                content(&[("same", "a"), ("changed", "B"), ("added", "n")]),
                NOW_DEVICE,
                now_ms,
            );
            assert_eq!(r.last_mod_ms, DEATH_MS + 1, "now_ms = {now_ms}");
            assert_eq!(r.tombstoned_at_ms, DEATH_MS, "the death clock survives");
            assert_eq!(r.fields["same"].last_mod, ALIVE_MS);
            for name in ["changed", "added"] {
                assert_eq!(r.fields[name].last_mod, DEATH_MS + 1, "{name}");
            }
            assert_eq!(
                merge_record(&r, &r)
                    .merged
                    .fields
                    .keys()
                    .collect::<Vec<_>>(),
                ["added", "changed", "same"],
                "a merge must keep every field the save wrote (now_ms = {now_ms})"
            );
        }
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
        let mut p = prior();
        assert_eq!(death_clock_of(&p), DEATH_MS, "a live record: as stored");
        p.tombstone = true;
        p.tombstoned_at_ms = 0;
        p.last_mod_ms = ALIVE_MS;
        assert_eq!(death_clock_of(&p), ALIVE_MS);
        p.tombstoned_at_ms = NOW_MS;
        assert_eq!(death_clock_of(&p), NOW_MS);
    }
}
