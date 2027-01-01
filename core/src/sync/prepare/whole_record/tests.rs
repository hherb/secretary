use super::*;
use crate::crypto::secret::SecretString;
use crate::vault::record::{RecordField, RecordFieldValue};

const RECORD: RecordId = [0x54; 16];
const A: [u8; 16] = [0x0A; 16];
const B: [u8; 16] = [0x0B; 16];
const DELETER: [u8; 16] = [0x0D; 16];
const DEATH_MS: u64 = 200;

type Fields<'a> = &'a [(&'a str, &'a str, u64)];

/// A live record last modified at `last_mod_ms`, every field by device `A`.
fn live(last_mod_ms: u64, tombstoned_at_ms: u64, fields: Fields) -> Record {
    let field = |value: &str, last_mod| RecordField {
        value: RecordFieldValue::Text(SecretString::from(value)),
        last_mod,
        device_uuid: A,
        unknown: BTreeMap::new(),
    };
    Record {
        record_uuid: RECORD,
        record_type: "login".to_string(),
        fields: fields
            .iter()
            .map(|(name, value, at)| (name.to_string(), field(value, *at)))
            .collect(),
        tags: Vec::new(),
        created_at_ms: 1,
        last_mod_ms,
        tombstone: false,
        tombstoned_at_ms,
        unknown: BTreeMap::new(),
    }
}

fn deleted() -> Record {
    Record {
        tombstone: true,
        ..live(DEATH_MS, DEATH_MS, &[])
    }
}

/// Fold `copies` pairwise in the given order, restore, and return the record
/// with its fields as `(name, value, last_mod)`.
fn merge(copies: &[(Record, &[[u8; 16]])]) -> (Record, Vec<(String, String, u64)>) {
    let versions: Vec<(BlockPlaintext, Vec<VectorClockEntry>)> = copies
        .iter()
        .map(|(record, devices)| {
            let plaintext = BlockPlaintext {
                block_version: 1,
                block_uuid: [0xBB; 16],
                block_name: "b".to_string(),
                schema_version: 1,
                records: vec![record.clone()],
                unknown: BTreeMap::new(),
            };
            let clock = devices
                .iter()
                .map(|device_uuid| VectorClockEntry {
                    device_uuid: *device_uuid,
                    counter: 1,
                })
                .collect();
            (plaintext, clock)
        })
        .collect();
    let folded = copies
        .iter()
        .map(|(record, _)| record.clone())
        .reduce(|a, b| merge_record(&a, &b).merged)
        .expect("at least one copy");
    let mut merged = BTreeMap::from([(RECORD, folded)]);
    restore_dropped_fields(&mut merged, versions.iter().map(|(p, c)| (p, c)));
    let record = merged.remove(&RECORD).expect("the record stays");
    let fields = record
        .fields
        .iter()
        .map(|(name, f)| match &f.value {
            RecordFieldValue::Text(s) => (name.clone(), s.expose().to_string(), f.last_mod),
            RecordFieldValue::Bytes(_) => unreachable!("text fields only"),
        })
        .collect();
    (record, fields)
}

fn owned(fields: Fields) -> Vec<(String, String, u64)> {
    fields
        .iter()
        .map(|(n, v, at)| (n.to_string(), v.to_string(), *at))
        .collect()
}

/// Two edits beat the deletion. A field both dropped comes back with the later
/// of the two values, an edit made after the deletion is never replaced by an
/// older value, and the fold order does not matter.
#[test]
fn two_edits_that_beat_the_deletion_are_merged_field_by_field() {
    let first = live(
        300,
        0,
        &[
            ("password", "p", 300),
            ("url", "old", 50),
            ("user", "a", 50),
        ],
    );
    let second = live(
        250,
        0,
        &[
            ("password", "o", 20),
            ("url", "new", 90),
            ("user", "b", 250),
        ],
    );
    let copies: [(Record, &[[u8; 16]]); 3] =
        [(first, &[A]), (second, &[B]), (deleted(), &[DELETER])];

    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let (record, fields) = merge(&order.map(|i| copies[i].clone()));
        assert_eq!(
            fields,
            owned(&[
                ("password", "p", 300),
                ("url", "new", DEATH_MS + 1),
                ("user", "b", 250),
            ]),
            "{order:?}"
        );
        assert_eq!((record.last_mod_ms, record.tombstoned_at_ms), (300, 200));
        assert_eq!(
            merge_record(&record, &deleted()).merged,
            record,
            "the next merge with the deletion takes nothing more"
        );
    }
}

/// What gives nothing back: a copy that lost to the deletion (an edit AT the
/// deletion included), and a copy another folded copy supersedes, whose writer
/// removed the field.
#[test]
fn a_beaten_or_superseded_copy_gives_nothing_back() {
    let edit = live(300, 0, &[("password", "p", 300)]);
    let want = owned(&[("password", "p", 300)]);

    for beaten_ms in [DEATH_MS - 1, DEATH_MS] {
        let beaten = live(beaten_ms, 0, &[("note", "n", beaten_ms)]);
        let copies: [(Record, &[[u8; 16]]); 3] = [
            (edit.clone(), &[A]),
            (beaten, &[B]),
            (deleted(), &[DELETER]),
        ];
        assert_eq!(merge(&copies).1, want, "beaten at {beaten_ms}");
    }

    let superseded = live(280, 0, &[("note", "removed later", 50)]);
    let copies: [(Record, &[[u8; 16]]); 3] =
        [(superseded, &[A]), (edit, &[A, B]), (deleted(), &[DELETER])];
    assert_eq!(merge(&copies).1, want, "superseded");
}

/// A build before #769 restored a record without re-clocking its fields, so
/// they sit at or before the record's own death clock (#1009). Such copies
/// beat the deletion too, and the merge repairs them.
#[test]
fn a_record_restored_by_an_older_build_keeps_its_fields() {
    let restored = live(250, DEATH_MS, &[("user", "a", 50)]);
    let edited = live(260, DEATH_MS, &[("password", "p", 260), ("user", "a", 50)]);
    assert_eq!(
        merge(&[(restored, &[A]), (edited, &[B])]).1,
        owned(&[("password", "p", 260), ("user", "a", DEATH_MS + 1)])
    );
}

/// A record that was never deleted, and one the deletion won, are left as the
/// merge made them.
#[test]
fn a_record_without_a_beaten_deletion_is_left_alone() {
    let edit = live(150, 0, &[("password", "p", 150), ("user", "a", 0)]);
    let (_, fields) = merge(&[(edit.clone(), &[A]), (edit.clone(), &[B])]);
    assert_eq!(fields, owned(&[("password", "p", 150), ("user", "a", 0)]));

    let (record, fields) = merge(&[(edit, &[A]), (deleted(), &[DELETER])]);
    assert!(record.tombstone);
    assert_eq!(fields, []);
}
