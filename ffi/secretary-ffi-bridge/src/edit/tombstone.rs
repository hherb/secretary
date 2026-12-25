//! D.1.5 record soft-delete primitives, layered on the D.1.4
//! native-`BlockPlaintext` round-trip. Each flips exactly one record's
//! tombstone flag and re-encrypts through the shared
//! [`super::save_plaintext`] tail — siblings, the block-level / record-level
//! / field-level `unknown` maps, and every field value survive
//! byte-faithfully (a resurrect re-clocks the record's fields, below).
//!
//! These are SEPARATE from [`super::edit_record`]: an edit locates only LIVE
//! records and preserves `tombstone` / `tombstoned_at_ms`, so it can neither
//! delete nor resurrect. The death-clock invariant
//! (`tombstone == true ⇒ tombstoned_at_ms == last_mod_ms`) is the core CRDT
//! merge layer's associativity hinge; these primitives maintain it:
//! `tombstone_record` sets all three of `tombstone` / `tombstoned_at_ms` /
//! `last_mod_ms` to `now_ms`; `resurrect_record` is a live edit at a clock
//! after the death clock that clears `tombstone`, bumps `last_mod_ms`,
//! PRESERVES the original `tombstoned_at_ms`, and re-clocks the fields that
//! death clock covers, which the merge would otherwise drop (#769).

use crate::error::detail;
use crate::error::FfiVaultError;
use crate::identity::UnlockedIdentity;
use secretary_core::vault::record::Record;

use crate::record::orchestration::decrypt_block_plaintext;
use crate::vault::OpenVaultManifest;

use super::rebuild::{alive_under, death_clock_of, live_write_clock};

/// Soft-delete one live record: set its tombstone flag and death clock.
///
/// Locates the record by `record_uuid` among LIVE records (`!tombstone`).
/// Fields are NOT cleared — the record stays fully resurrectable. Sets
/// `tombstone = true`, `tombstoned_at_ms = now_ms`, `last_mod_ms = now_ms`
/// (maintaining the death-clock invariant), preserves everything else, and
/// re-encrypts through `super::save_plaintext`.
///
/// # Errors
///
/// [`FfiVaultError::RecordNotFound`] (no LIVE record with this UUID — covers
/// both absent and already-tombstoned), [`FfiVaultError::BlockNotFound`],
/// [`FfiVaultError::CorruptVault`], or the save-tail error surface.
pub fn tombstone_record(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    block_uuid: [u8; 16],
    record_uuid: [u8; 16],
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Result<(), FfiVaultError> {
    let mut plaintext = decrypt_block_plaintext(identity, manifest, &block_uuid)?;
    let record = plaintext
        .records
        .iter_mut()
        .find(|r| r.record_uuid == record_uuid && !r.tombstone)
        .ok_or_else(|| FfiVaultError::RecordNotFound {
            uuid_hex: detail::uuid_hex(&record_uuid),
        })?;

    record.tombstone = true;
    record.tombstoned_at_ms = now_ms;
    record.last_mod_ms = now_ms;

    super::save_plaintext(identity, manifest, plaintext, device_uuid, now_ms)
}

/// Resurrect one tombstoned record: clear its tombstone flag.
///
/// Locates the record by `record_uuid` among TOMBSTONED records
/// (`tombstone == true`), applies `resurrect` and re-encrypts through
/// `super::save_plaintext`. The record comes back live with its field values
/// and all `unknown` maps untouched, its `tombstoned_at_ms` PRESERVED (so a
/// peer's later delete still wins under core's merge), and its fields
/// re-clocked as this device's write at the restore. Without the re-clock the
/// next merge would empty the record (#769). With it, the restored value of
/// a field wins last-write-wins over a peer's edit of that field stamped
/// before the restore.
///
/// The restore is clocked at `now_ms`, or one past the death clock when
/// `now_ms` is not already after it (`live_write_clock`): the death clock is
/// the deleting device's wall clock, which can run ahead of this one.
///
/// # Errors
///
/// [`FfiVaultError::RecordNotFound`] (no TOMBSTONED record with this UUID —
/// covers both absent and already-live), [`FfiVaultError::BlockNotFound`],
/// [`FfiVaultError::CorruptVault`], or the save-tail error surface.
pub fn resurrect_record(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    block_uuid: [u8; 16],
    record_uuid: [u8; 16],
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Result<(), FfiVaultError> {
    let mut plaintext = decrypt_block_plaintext(identity, manifest, &block_uuid)?;
    let record = plaintext
        .records
        .iter_mut()
        .find(|r| r.record_uuid == record_uuid && r.tombstone)
        .ok_or_else(|| FfiVaultError::RecordNotFound {
            uuid_hex: detail::uuid_hex(&record_uuid),
        })?;

    resurrect(record, device_uuid, now_ms);

    super::save_plaintext(identity, manifest, plaintext, device_uuid, now_ms)
}

/// Make the tombstoned `record` live again, as `device_uuid`'s write at
/// `now_ms`: the record-level half of [`resurrect_record`], with no I/O.
///
/// The write is clocked past the record's death clock (`live_write_clock`
/// over `death_clock_of`), and that clock becomes `last_mod_ms`.
/// `tombstoned_at_ms` is PRESERVED. A tombstone keeps the record's fields so
/// it stays resurrectable, but leaves their clocks at or before the death
/// clock, where core's merge treats them as dead (crypto-design §11.3's
/// staleness filter). So every such field is re-clocked to the write and
/// attributed to `device_uuid`; clearing the flag alone gives a record that
/// reads back whole locally and loses those fields on its first merge, even
/// with itself. Values and field-level `unknown` are untouched.
///
/// A field already alive under the death clock keeps its clock and author. A
/// well-formed tombstone has none (§11.5: its death clock is at or after
/// every field's `last_mod`), so in practice every field is re-clocked; the
/// exception is a delete stamped behind a field's clock, by a device whose
/// clock runs behind the one that wrote the field.
fn resurrect(record: &mut Record, device_uuid: [u8; 16], now_ms: u64) {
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

    use secretary_core::crypto::secret::SecretString;
    use secretary_core::vault::block::BlockPlaintext;
    use secretary_core::vault::conflict::merge_record;
    use secretary_core::vault::record::{RecordField, RecordFieldValue, UnknownValue};

    use super::super::{BLOCK_VERSION_V1, SCHEMA_VERSION_V1};
    use crate::test_support::open_writable_golden_001;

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
    /// `tombstone_record` leaves them.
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

    /// The correctness keystone for the D.1.5 soft-delete slice: a
    /// tombstone followed by a resurrect must preserve forward-compat
    /// `unknown` at ALL THREE levels (block / record / field) and the
    /// record's fields, and must maintain the death-clock invariant
    /// (set on tombstone, PRESERVED on resurrect). Built via `core`
    /// because the bridge input types intentionally cannot mint
    /// `unknown` keys.
    #[test]
    fn tombstone_then_resurrect_preserves_unknown_and_death_clock() {
        let (_tmp, opened) = open_writable_golden_001();
        let block_uuid = [0x53u8; 16];
        let record_uuid = [0x54u8; 16];

        // A single CBOR int (0x01) is a valid canonical-CBOR unknown value.
        let mk = || UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical cbor unknown");

        let mut block_unknown = BTreeMap::new();
        block_unknown.insert("x_block".to_string(), mk());

        let mut record_unknown = BTreeMap::new();
        record_unknown.insert("x_rec".to_string(), mk());

        let mut field_unknown = BTreeMap::new();
        field_unknown.insert("x_fld".to_string(), mk());

        let mut fields = BTreeMap::new();
        fields.insert(
            "user".to_string(),
            RecordField {
                value: RecordFieldValue::Text(SecretString::from("alice")),
                last_mod: 1_000,
                device_uuid: DEVICE_UUID,
                unknown: field_unknown,
            },
        );

        let plaintext = BlockPlaintext {
            block_version: BLOCK_VERSION_V1,
            block_uuid,
            block_name: "Keystone".to_string(),
            schema_version: SCHEMA_VERSION_V1,
            records: vec![Record {
                record_uuid,
                record_type: "login".to_string(),
                fields,
                tags: vec![],
                created_at_ms: 1_000,
                last_mod_ms: 1_000,
                tombstone: false,
                tombstoned_at_ms: 0,
                unknown: record_unknown,
            }],
            unknown: block_unknown,
        };

        super::super::save_plaintext(
            &opened.identity,
            &opened.manifest,
            plaintext,
            DEVICE_UUID,
            1_000,
        )
        .expect("save synthetic plaintext");

        // 1. Tombstone the record.
        tombstone_record(
            &opened.identity,
            &opened.manifest,
            block_uuid,
            record_uuid,
            DEVICE_UUID,
            2_000,
        )
        .expect("tombstone_record");

        let after = decrypt_block_plaintext(&opened.identity, &opened.manifest, &block_uuid)
            .expect("decrypt after tombstone");
        assert!(
            after.unknown.contains_key("x_block"),
            "block-level unknown 'x_block' must survive a tombstone"
        );
        let rec = after
            .records
            .iter()
            .find(|r| r.record_uuid == record_uuid)
            .expect("record present after tombstone");
        assert!(rec.tombstone, "record must be tombstoned");
        assert_eq!(
            rec.tombstoned_at_ms, 2_000,
            "death clock set to now_ms on tombstone"
        );
        assert_eq!(
            rec.last_mod_ms, 2_000,
            "last_mod_ms set to now_ms on tombstone"
        );
        assert!(
            rec.unknown.contains_key("x_rec"),
            "record-level unknown 'x_rec' must survive a tombstone"
        );
        let user = rec
            .fields
            .get("user")
            .expect("fields NOT cleared on tombstone");
        assert!(
            user.unknown.contains_key("x_fld"),
            "field-level unknown 'x_fld' must survive a tombstone"
        );
        match &user.value {
            RecordFieldValue::Text(s) => assert_eq!(
                *s,
                SecretString::from("alice"),
                "field value must be unchanged by a tombstone"
            ),
            other => panic!("expected Text, got {other:?}"),
        }

        // 2. Resurrect the record at a newer clock.
        resurrect_record(
            &opened.identity,
            &opened.manifest,
            block_uuid,
            record_uuid,
            RESURRECTING_DEVICE_UUID,
            3_000,
        )
        .expect("resurrect_record");

        let after = decrypt_block_plaintext(&opened.identity, &opened.manifest, &block_uuid)
            .expect("decrypt after resurrect");
        assert!(
            after.unknown.contains_key("x_block"),
            "block-level unknown 'x_block' must survive a resurrect"
        );
        let rec = after
            .records
            .iter()
            .find(|r| r.record_uuid == record_uuid)
            .expect("record present after resurrect");
        assert!(!rec.tombstone, "record must be live after resurrect");
        assert_eq!(
            rec.tombstoned_at_ms, 2_000,
            "tombstoned_at_ms PRESERVED across resurrect"
        );
        assert_eq!(
            rec.last_mod_ms, 3_000,
            "last_mod_ms bumped to now_ms on resurrect"
        );
        assert!(
            rec.unknown.contains_key("x_rec"),
            "record-level unknown 'x_rec' must survive a resurrect"
        );
        let user = rec
            .fields
            .get("user")
            .expect("field 'user' present after resurrect");
        assert!(
            user.unknown.contains_key("x_fld"),
            "field-level unknown 'x_fld' must survive a resurrect"
        );
        match &user.value {
            RecordFieldValue::Text(s) => assert_eq!(*s, SecretString::from("alice")),
            other => panic!("expected Text, got {other:?}"),
        }
        // #769: the field was last written before the death clock, so core's
        // merge would drop it unless the resurrect re-clocks it.
        assert_eq!(
            (user.last_mod, user.device_uuid),
            (3_000, RESURRECTING_DEVICE_UUID),
            "a field dead under the death clock is re-clocked by the resurrect"
        );
        assert!(
            merge_record(rec, rec).merged.fields.contains_key("user"),
            "a resurrected record must keep its fields through a merge"
        );
    }
}
