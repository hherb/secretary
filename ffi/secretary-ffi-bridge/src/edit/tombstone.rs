//! D.1.5 record soft-delete primitives, layered on the D.1.4
//! native-`BlockPlaintext` round-trip. Each flips exactly one record's
//! tombstone flag and re-encrypts through the shared
//! [`super::save_plaintext`] tail — siblings, the block-level / record-level
//! / field-level `unknown` maps, and every untouched field survive
//! byte-faithfully.
//!
//! These are SEPARATE from [`super::edit_record`]: an edit locates only LIVE
//! records and preserves `tombstone` / `tombstoned_at_ms`, so it can neither
//! delete nor resurrect. The death-clock invariant
//! (`tombstone == true ⇒ tombstoned_at_ms == last_mod_ms`) is the core CRDT
//! merge layer's associativity hinge; these primitives maintain it:
//! `tombstone_record` sets all three of `tombstone` / `tombstoned_at_ms` /
//! `last_mod_ms` to `now_ms`; `resurrect_record` is a live edit at a newer
//! clock that clears `tombstone`, bumps `last_mod_ms`, PRESERVES the
//! original `tombstoned_at_ms`, and re-clocks the fields that death clock
//! covers, which the merge would otherwise drop (#769).

use crate::error::detail;
use crate::error::FfiVaultError;
use crate::identity::UnlockedIdentity;
use secretary_core::vault::record::Record;

use crate::record::orchestration::decrypt_block_plaintext;
use crate::vault::OpenVaultManifest;

use super::rebuild::alive_under;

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
/// (`tombstone == true`). Sets `tombstone = false`, bumps
/// `last_mod_ms = now_ms`, and PRESERVES the original `tombstoned_at_ms`
/// (so a concurrent peer's later delete still wins under core's merge).
/// Field values and all `unknown` maps survive untouched. Every field last
/// written at or before the death clock is re-clocked to `now_ms` and
/// attributed to `device_uuid` (`reclock_dead_fields`): the undelete
/// is this device's write of those fields, and without it the next merge
/// would empty the record (#769).
///
/// Assumes `now_ms` is monotonic (> the preserved `tombstoned_at_ms`), as
/// elsewhere in the bridge; a stale clock would momentarily produce
/// `tombstoned_at_ms > last_mod_ms` (core defensively clamps on merge) and
/// leave the re-clocked fields dead to the merge.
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

    record.tombstone = false;
    record.last_mod_ms = now_ms;
    // tombstoned_at_ms intentionally PRESERVED.
    reclock_dead_fields(record, device_uuid, now_ms);

    super::save_plaintext(identity, manifest, plaintext, device_uuid, now_ms)
}

/// Re-clock every field core's merge would treat as dead under `record`'s
/// death clock (crypto-design §11.3's staleness filter) to `now_ms`, written
/// by `device_uuid`. A tombstone keeps the record's fields so it stays
/// resurrectable, but leaves their clocks at or before the death clock;
/// clearing the flag alone gives a record that reads back whole locally and
/// loses every such field on its first merge, even with itself. A field
/// already alive (re-clocked by an earlier undelete that a peer's later
/// delete did not cover) keeps its clock, so this write cannot clobber a
/// concurrent edit of it. Values and field-level `unknown` are untouched.
fn reclock_dead_fields(record: &mut Record, device_uuid: [u8; 16], now_ms: u64) {
    let death_clock = record.tombstoned_at_ms;
    for field in record.fields.values_mut() {
        if !alive_under(field.last_mod, death_clock) {
            field.last_mod = now_ms;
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

    /// #769: only the fields the merge would drop are re-clocked. One written
    /// before the death clock and one written AT it (the filter is `<=`) move
    /// to the resurrecting write; one already alive keeps its clock and
    /// author, so the undelete cannot win a field-level race it has no part
    /// in. The merge then keeps all three.
    #[test]
    fn reclock_dead_fields_moves_exactly_the_fields_a_merge_would_drop() {
        const DEATH_MS: u64 = 2_000;
        const ALIVE_MS: u64 = 2_500;
        const NOW_MS: u64 = 3_000;
        let field = |last_mod: u64| RecordField {
            value: RecordFieldValue::Text(SecretString::from("v")),
            last_mod,
            device_uuid: DEVICE_UUID,
            unknown: BTreeMap::from([(
                "x_fld".to_string(),
                UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical cbor unknown"),
            )]),
        };
        let mut record = Record {
            record_uuid: [0x54; 16],
            record_type: "login".to_string(),
            fields: BTreeMap::from([
                ("stale".to_string(), field(1_000)),
                ("edge".to_string(), field(DEATH_MS)),
                ("alive".to_string(), field(ALIVE_MS)),
            ]),
            tags: vec![],
            created_at_ms: 1_000,
            last_mod_ms: NOW_MS,
            tombstone: false,
            tombstoned_at_ms: DEATH_MS,
            unknown: BTreeMap::new(),
        };

        reclock_dead_fields(&mut record, RESURRECTING_DEVICE_UUID, NOW_MS);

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
            merge_record(&record, &record)
                .merged
                .fields
                .keys()
                .collect::<Vec<_>>(),
            ["alive", "edge", "stale"],
            "a merge must keep every field of the resurrected record"
        );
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
