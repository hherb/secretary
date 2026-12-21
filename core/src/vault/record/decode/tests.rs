//! Decoder tests: absent-vs-default semantics and schema rejections.

use crate::vault::record::test_support::*;
use crate::vault::record::*;
use crate::vault::test_support::cbor_map_bytes_unsorted;

use super::{parse_field_map, take_fields_map};

mod canonical;

// ---- Absent-vs-default semantics -------------------------------------

#[test]
fn decode_omits_tombstone_treated_as_false() {
    // Encode a Record (with tombstone=false → wire-absent), decode,
    // verify the in-memory representation has tombstone == false.
    let r = dummy_record();
    assert!(!r.tombstone);
    let bytes = encode(&r).expect("encode");
    let parsed = decode(bytes.expose()).expect("decode");
    assert!(
        !parsed.tombstone,
        "absent tombstone key on the wire decodes to false"
    );
}

#[test]
fn decode_explicit_tombstone_false_round_trips_as_absent() {
    // Encoding `tombstone = false` MUST omit the "tombstone" key from
    // the wire (canonical absence-equals-default per §6.3).
    let r = dummy_record();
    assert!(!r.tombstone);
    let bytes = encode(&r).expect("encode");

    // Re-parse via ciborium directly (bypassing decode()) so we can
    // inspect the raw map keys without depending on Record's view.
    let value: Value =
        ciborium::de::from_reader(bytes.expose()).expect("ciborium parse of canonical record");
    let entries = match value {
        Value::Map(e) => e,
        _ => panic!("encoded record is not a CBOR map"),
    };
    let has_tombstone_key = entries.iter().any(|(k, _)| match k {
        Value::Text(s) => s == "tombstone",
        _ => false,
    });
    assert!(
        !has_tombstone_key,
        "tombstone=false MUST be wire-absent (one canonical form)"
    );
}

#[test]
fn decode_omits_tombstoned_at_ms_treated_as_zero() {
    // Encode a Record (with tombstoned_at_ms=0 → wire-absent), decode,
    // verify the in-memory representation has tombstoned_at_ms == 0.
    let r = dummy_record();
    assert_eq!(r.tombstoned_at_ms, 0);
    let bytes = encode(&r).expect("encode");
    let parsed = decode(bytes.expose()).expect("decode");
    assert_eq!(
        parsed.tombstoned_at_ms, 0,
        "absent tombstoned_at_ms key on the wire decodes to 0"
    );
}

#[test]
fn decode_explicit_tombstoned_at_ms_zero_round_trips_as_absent() {
    // Encoding `tombstoned_at_ms = 0` MUST omit the "tombstoned_at_ms"
    // key from the wire (canonical absence-equals-default per §6.3).
    let r = dummy_record();
    assert_eq!(r.tombstoned_at_ms, 0);
    let bytes = encode(&r).expect("encode");
    let value: Value =
        ciborium::de::from_reader(bytes.expose()).expect("ciborium parse of canonical record");
    let entries = match value {
        Value::Map(e) => e,
        _ => panic!("encoded record is not a CBOR map"),
    };
    let has_key = entries.iter().any(|(k, _)| match k {
        Value::Text(s) => s == "tombstoned_at_ms",
        _ => false,
    });
    assert!(
        !has_key,
        "tombstoned_at_ms=0 MUST be wire-absent (one canonical form)"
    );
}

#[test]
fn roundtrip_preserves_nonzero_tombstoned_at_ms() {
    // A non-zero tombstoned_at_ms is encoded as an explicit u64 key
    // and decodes back to the same value.
    let mut r = dummy_record();
    r.tombstone = true;
    r.last_mod_ms = 1_714_060_800_500;
    r.tombstoned_at_ms = 1_714_060_800_500;
    let bytes = encode(&r).expect("encode");
    let parsed = decode(bytes.expose()).expect("decode");
    assert!(parsed.tombstone);
    assert_eq!(parsed.tombstoned_at_ms, 1_714_060_800_500);
    // Re-encode is bit-identical (canonical-CBOR round-trip invariant).
    let bytes2 = encode(&parsed).expect("encode parsed");
    assert_eq!(bytes, bytes2);
}

#[test]
fn decode_omits_tags_treated_as_empty() {
    // Hand-build a CBOR map missing the "tags" key. The encoder also
    // omits empty tags, so we can just rely on encode() of a record
    // with empty tags and verify decode round-trips to Vec::new().
    let r = dummy_record();
    assert!(r.tags.is_empty());
    let bytes = encode(&r).expect("encode");
    let parsed = decode(bytes.expose()).expect("decode");
    assert!(parsed.tags.is_empty(), "absent tags key decodes to empty");
}

#[test]
fn decode_empty_tags_round_trips_as_absent() {
    let r = dummy_record();
    assert!(r.tags.is_empty());
    let bytes = encode(&r).expect("encode");

    let value: Value = ciborium::de::from_reader(bytes.expose()).expect("ciborium parse");
    let entries = match value {
        Value::Map(e) => e,
        _ => panic!("encoded record is not a CBOR map"),
    };
    let has_tags_key = entries.iter().any(|(k, _)| match k {
        Value::Text(s) => s == "tags",
        _ => false,
    });
    assert!(
        !has_tags_key,
        "empty tags MUST be wire-absent (one canonical form)"
    );
}

/// `record/decode.rs` — the `fields` map. THE site the issue names: `key`
/// here is a decrypted user field name, not a spec constant.
#[test]
fn duplicate_key_in_fields_map_reports_index_not_the_field_name() {
    const SECRET_FIELD_NAME: &str = "amex-cvv";

    // The `take_fields_map` duplicate check (`out.contains_key`) only
    // fires once the FIRST occurrence of the field name has been
    // fully parsed and inserted into `out`, so — unlike the brief's
    // sketch — the first entry's inner map must be a complete,
    // well-formed field map (value + last_mod + device_uuid), or
    // `parse_field_map` rejects it with `MissingField` before the
    // second occurrence is ever reached. The second (duplicate)
    // entry's inner map is never parsed, so its contents don't matter.
    let field_entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(SECRET_FIELD_NAME.into()),
            Value::Map(vec![
                (
                    Value::Text(KEY_VALUE.into()),
                    Value::Text("4111111111111111".into()),
                ),
                (Value::Text(KEY_LAST_MOD.into()), Value::Integer(1.into())),
                (
                    Value::Text(KEY_DEVICE_UUID.into()),
                    Value::Bytes(vec![0u8; RECORD_UUID_LEN]),
                ),
            ]),
        ),
        (
            Value::Text(SECRET_FIELD_NAME.into()),
            Value::Map(vec![(
                Value::Text(KEY_VALUE.into()),
                Value::Text("duplicate".into()),
            )]),
        ),
    ];

    let err = take_fields_map(&Value::Map(field_entries))
        .expect_err("duplicate field name must be rejected");

    assert!(
        matches!(
            err,
            RecordError::DuplicateKey { field: "fields", index } if index == 1
        ),
        "expected DuplicateKey {{ field: \"fields\", index: 1 }}, got {err:?}"
    );
    assert!(
        !format!("{err}").contains(SECRET_FIELD_NAME),
        "THE #474 leak: decrypted field name in the message: {err}"
    );
}

/// `record/decode.rs` — the field-level map.
#[test]
fn duplicate_key_in_field_map_reports_index_and_field_hint() {
    let entries: Vec<(Value, Value)> = vec![
        (Value::Text(KEY_VALUE.into()), Value::Text("a".into())),
        (Value::Text(KEY_VALUE.into()), Value::Text("b".into())),
    ];

    let err = parse_field_map(&Value::Map(entries))
        .expect_err("duplicate field-level key must be rejected");

    assert!(
        matches!(
            err,
            RecordError::DuplicateKey { field: "<field>", index } if index == 1
        ),
        "expected DuplicateKey {{ field: \"<field>\", index: 1 }}, got {err:?}"
    );
    // The map key must not survive into the message. At this map level
    // the keys are normally the fixed constants `value` / `last_mod` /
    // `device_uuid`, but the `unknown` forward-compat bucket can carry
    // arbitrary caller-supplied key strings, so this level is a real
    // leak channel too, not just a theoretical one.
    assert!(
        !format!("{err}").contains(KEY_VALUE),
        "the map key leaked into the message: {err}"
    );
}

#[test]
fn reject_wrong_type_for_known_field() {
    // last_mod_ms as a text string.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    for (k, v) in entries.iter_mut() {
        if let Value::Text(s) = k {
            if s == KEY_LAST_MOD_MS {
                *v = Value::Text("not-a-number".into());
            }
        }
    }
    let bytes = encode_entries_canonical(&entries);
    let err = decode(&bytes).expect_err("text for u64 field must be rejected");
    assert!(
        matches!(
            err,
            RecordError::WrongType {
                field: "last_mod_ms",
                expected: "unsigned integer",
            }
        ),
        "expected WrongType {{ field: \"last_mod_ms\", expected: \"unsigned integer\" }}, got {err:?}"
    );
}

#[test]
fn reject_invalid_uuid_length() {
    // record_uuid = 15 bytes instead of 16.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    for (k, v) in entries.iter_mut() {
        if let Value::Text(s) = k {
            if s == KEY_RECORD_UUID {
                *v = Value::Bytes(vec![0u8; 15]);
            }
        }
    }
    let bytes = encode_entries_canonical(&entries);
    let err = decode(&bytes).expect_err("15-byte record_uuid must be rejected");
    assert!(
        matches!(
            err,
            RecordError::InvalidUuid {
                field: "record_uuid",
                length: 15,
            }
        ),
        "expected InvalidUuid {{ field: \"record_uuid\", length: 15 }}, got {err:?}"
    );
}

#[test]
fn reject_missing_required_field() {
    // Drop record_uuid entirely.
    let r = dummy_record();
    let entries: Vec<(Value, Value)> = record_entries_canonical(&r)
        .into_iter()
        .filter(|(k, _)| match k {
            Value::Text(s) => s != KEY_RECORD_UUID,
            _ => true,
        })
        .collect();
    let bytes = encode_entries_canonical(&entries);
    let err = decode(&bytes).expect_err("missing record_uuid must be rejected");
    assert!(
        matches!(
            err,
            RecordError::MissingField {
                field: "record_uuid"
            }
        ),
        "expected MissingField {{ field: \"record_uuid\" }}, got {err:?}"
    );
}

#[test]
fn reject_non_text_key_in_record_map() {
    // Build a top-level record map with one integer key alongside
    // the standard text keys. The float/tag walker accepts integer
    // keys; parse_record_map's text-key check catches it.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    entries.push((Value::Integer(7u64.into()), Value::Text("oops".into())));
    let bytes = cbor_map_bytes_unsorted(&entries);
    let err = decode(&bytes).expect_err("integer key must be rejected");
    assert!(
        matches!(err, RecordError::NonTextKey),
        "expected NonTextKey, got {err:?}"
    );
}

#[test]
fn reject_top_level_not_a_map() {
    // A CBOR array instead of a map.
    let array = Value::Array(vec![
        Value::Integer(1u64.into()),
        Value::Integer(2u64.into()),
    ]);
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&array, &mut buf).expect("encode array");
    let err = decode(&buf).expect_err("non-map top level must be rejected");
    assert!(
        matches!(err, RecordError::NotAMap),
        "expected NotAMap, got {err:?}"
    );
}
