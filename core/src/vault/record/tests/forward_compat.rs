//! Forward-compat (§6.3.2) tests.

use crate::vault::record::test_support::*;
use crate::vault::record::*;

use crate::vault::canonical::canonical_sort_entries;

// ---- Forward-compat (§6.3.2) -----------------------------------------

#[test]
fn roundtrip_preserves_unknown_record_level_key() {
    // Build a record-level map by hand: take a canonical record's
    // entry list, splice in a forward-compat key, sort, encode.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    entries.push((
        Value::Text("future_meta".into()),
        Value::Text("v2-extra".into()),
    ));
    let bytes = encode_entries_canonical(&entries);

    let parsed = decode(&bytes).expect("decode with unknown record-level key");
    assert!(
        parsed.unknown.contains_key("future_meta"),
        "unknown record-level key landed in record.unknown"
    );

    let bytes_again = encode(&parsed).expect("re-encode with preserved unknown");
    assert_eq!(
        bytes.as_slice(),
        bytes_again.expose(),
        "unknown record-level key round-trips bit-identically"
    );
}

#[test]
fn roundtrip_preserves_unknown_field_level_key() {
    // Build a single field's map by hand with one extra key, splice
    // it into a record's "fields" map, and verify the record-level
    // round-trip is bit-identical.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);

    // Construct a hand-built field map: known keys + one unknown.
    let inner_field_entries: Vec<(Value, Value)> = vec![
        (Value::Text(KEY_VALUE.into()), Value::Text("alice".into())),
        (
            Value::Text(KEY_LAST_MOD.into()),
            Value::Integer(11u64.into()),
        ),
        (
            Value::Text(KEY_DEVICE_UUID.into()),
            Value::Bytes(ZERO_DEVICE_UUID.to_vec()),
        ),
        (Value::Text("future_attr".into()), Value::Text("xyz".into())),
    ];
    let sorted_inner =
        canonical_sort_entries(&inner_field_entries).expect("canonical_sort_entries inner field");

    let outer_fields_entries: Vec<(Value, Value)> =
        vec![(Value::Text("username".into()), Value::Map(sorted_inner))];
    let sorted_fields =
        canonical_sort_entries(&outer_fields_entries).expect("canonical_sort_entries outer fields");

    // Replace the existing "fields" entry in the record-level entry
    // list (it currently points at an empty inner map).
    for (k, v) in entries.iter_mut() {
        if let Value::Text(s) = k {
            if s == KEY_FIELDS {
                *v = Value::Map(sorted_fields.clone());
            }
        }
    }
    let bytes = encode_entries_canonical(&entries);

    let parsed = decode(&bytes).expect("decode with unknown field-level key");
    let username = parsed
        .fields
        .get("username")
        .expect("username field present");
    assert!(
        username.unknown.contains_key("future_attr"),
        "unknown field-level key landed in field.unknown"
    );

    let bytes_again = encode(&parsed).expect("re-encode preserves unknown field key");
    assert_eq!(
        bytes.as_slice(),
        bytes_again.expose(),
        "unknown field-level key round-trips bit-identically"
    );
}

#[test]
fn roundtrip_preserves_both_levels() {
    // Record-level unknown + field-level unknown simultaneously.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);

    // Record-level unknown
    entries.push((
        Value::Text("future_meta".into()),
        Value::Text("v2-record".into()),
    ));

    // Field-level unknown: build a fields-map containing one known
    // field with one unknown key.
    let inner_field_entries: Vec<(Value, Value)> = vec![
        (Value::Text(KEY_VALUE.into()), Value::Text("alice".into())),
        (
            Value::Text(KEY_LAST_MOD.into()),
            Value::Integer(13u64.into()),
        ),
        (
            Value::Text(KEY_DEVICE_UUID.into()),
            Value::Bytes(ZERO_DEVICE_UUID.to_vec()),
        ),
        (
            Value::Text("future_attr".into()),
            Value::Text("v2-field".into()),
        ),
    ];
    let sorted_inner = canonical_sort_entries(&inner_field_entries).expect("sort inner field");
    let outer_fields_entries: Vec<(Value, Value)> =
        vec![(Value::Text("username".into()), Value::Map(sorted_inner))];
    let sorted_fields = canonical_sort_entries(&outer_fields_entries).expect("sort outer fields");
    for (k, v) in entries.iter_mut() {
        if let Value::Text(s) = k {
            if s == KEY_FIELDS {
                *v = Value::Map(sorted_fields.clone());
            }
        }
    }

    let bytes = encode_entries_canonical(&entries);
    let parsed = decode(&bytes).expect("decode both-level unknowns");

    assert!(parsed.unknown.contains_key("future_meta"));
    let username = parsed.fields.get("username").expect("username present");
    assert!(username.unknown.contains_key("future_attr"));

    let bytes_again = encode(&parsed).expect("re-encode");
    assert_eq!(bytes.as_slice(), bytes_again.expose());
}

#[test]
fn unknown_value_with_nested_map_or_array() {
    // Unknown record-level key whose value is a non-leaf CBOR
    // structure: a map containing both a primitive and a sub-array.
    let nested_inner = vec![
        (Value::Text("a".into()), Value::Integer(1u64.into())),
        (
            Value::Text("b".into()),
            Value::Array(vec![
                Value::Integer(2u64.into()),
                Value::Integer(3u64.into()),
            ]),
        ),
    ];
    let sorted_nested = canonical_sort_entries(&nested_inner).expect("sort nested map");

    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    entries.push((
        Value::Text("future_struct".into()),
        Value::Map(sorted_nested),
    ));
    let bytes = encode_entries_canonical(&entries);

    let parsed = decode(&bytes).expect("decode nested unknown");
    assert!(parsed.unknown.contains_key("future_struct"));
    let bytes_again = encode(&parsed).expect("re-encode nested unknown");
    assert_eq!(
        bytes.as_slice(),
        bytes_again.expose(),
        "nested-map unknown value round-trips bit-identically"
    );
}

/// Ground truth for the Python clean-room conformance decoder
/// (`core/tests/python/conformance.py`'s `py_decode_record`), which
/// #592 found REJECTING two shapes this decoder ACCEPTS: a subtree
/// carrying a duplicate key, or keys out of canonical order, inside a
/// forward-compat `unknown` bag. Modelled on the manifest module's
/// `unknown_subtree_tolerates_key_order_and_duplicates_but_not_encoding`
/// (`core/src/vault/manifest/decode/tests/shapes.rs`) -- same splice-over-a-
/// needle technique, same six-reject/two-accept shape set -- extended
/// to the second level a [`Record`] has, [`RecordField::unknown`].
/// That is the record analogue of the manifest's own nested bags: a
/// `Manifest` carries `unknown` at THREE levels (top, `BlockEntry`,
/// `TrashEntry`), which `core/tests/manifest_canonicality_kat.rs`
/// covers with a 3-level corpus -- the manifest twin cited above
/// exercises only the top one. Retention must hold at BOTH levels
/// independently: an earlier task in this slice cost two review
/// rounds because a design scoped byte retention to the top level
/// only and a reviewer had to find the nested case by execution
/// afterwards. This test exercises both from the start, at both a
/// record-level and a field-level unknown subtree, so a regression at
/// either level fails here rather than only in the Python decoder.
#[test]
fn unknown_subtree_tolerates_key_order_and_duplicates_but_not_encoding_at_both_levels() {
    // `{"a": 1}` / `{"b": 2}` -- the two subtrees spliced over, one per
    // level and distinct from each other so the byte-offset search
    // below cannot confuse the two.
    const RECORD_BASE: &[u8] = &[0xA1, 0x61, b'a', 0x01];
    const FIELD_BASE: &[u8] = &[0xA1, 0x61, b'b', 0x02];

    let mut r = dummy_record();
    r.unknown.insert(
        "zzz_future".into(),
        UnknownValue::from_canonical_cbor(RECORD_BASE).expect("UnknownValue"),
    );
    let mut field = dummy_field(RecordFieldValue::Text("alice".into()), 1);
    field.unknown.insert(
        "zzz_future_field".into(),
        UnknownValue::from_canonical_cbor(FIELD_BASE).expect("UnknownValue"),
    );
    r.fields.insert("username".into(), field);

    let encoded = encode(&r).expect("encode");
    let bytes = encoded.expose().to_vec();
    decode(&bytes).expect("baseline: the unspliced fixture must decode");

    let find_one = |needle: &[u8]| -> usize {
        let hits: Vec<usize> = bytes
            .windows(needle.len())
            .enumerate()
            .filter(|(_, w)| *w == needle)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "needle must occur exactly once, or the splice below is \
             overwriting something else"
        );
        hits[0]
    };
    let record_at = find_one(RECORD_BASE);
    let field_at = find_one(FIELD_BASE);
    // Both needles are the same length (4 bytes), so one splice
    // closure serves both sites.
    assert_eq!(RECORD_BASE.len(), FIELD_BASE.len());
    let splice = |at: usize, repl: &[u8]| -> Vec<u8> {
        let mut v = bytes.clone();
        v.splice(at..at + RECORD_BASE.len(), repl.iter().copied());
        v
    };

    // REJECTED: every encoding-level departure from the deterministic
    // profile, at either level's unknown subtree.
    let reject_shapes: [(&str, &[u8]); 6] = [
        ("indefinite-length map", &[0xBFu8, 0x61, b'a', 0x01, 0xFF]),
        (
            "non-shortest-form integer",
            &[0xA1u8, 0x61, b'a', 0x18, 0x01],
        ),
        (
            "indefinite-length text string",
            &[0xA1u8, 0x61, b'a', 0x7F, 0x61, b'x', 0xFF],
        ),
        (
            "indefinite-length byte string",
            &[0xA1u8, 0x61, b'a', 0x5F, 0x41, 0xAA, 0xFF],
        ),
        (
            "indefinite-length array",
            &[0xA1u8, 0x61, b'a', 0x9F, 0x01, 0xFF],
        ),
        (
            // A non-shortest LENGTH prefix, as distinct from a
            // non-shortest integer VALUE above: `B8 01` is a 1-entry
            // map written with a uint8 count header where `A1` suffices.
            "non-shortest-form map length",
            &[0xB8u8, 0x01, 0x61, b'a', 0x01],
        ),
    ];
    for (level, at) in [("record-level", record_at), ("field-level", field_at)] {
        for (what, repl) in reject_shapes {
            match decode(&splice(at, repl)) {
                Err(RecordError::NonCanonicalEncoding) => {}
                other => panic!(
                    "{what} inside {level} unknown subtree: expected \
                     NonCanonicalEncoding, got {other:?}"
                ),
            }
        }
    }

    // ACCEPTED: the two order-carrying shapes, which are exactly the
    // residual crypto-design §6.2 rules 1/5 leave unenforced inside an
    // unknown subtree (`RecordError::DuplicateKey`'s own doc names it).
    let accept_shapes: [(&str, &[u8]); 2] = [
        (
            "duplicate key",
            &[0xA2u8, 0x61, b'a', 0x01, 0x61, b'a', 0x02],
        ),
        (
            "keys out of canonical order",
            &[0xA2u8, 0x62, b'z', b'z', 0x01, 0x61, b'a', 0x02],
        ),
    ];
    for (level, at) in [("record-level", record_at), ("field-level", field_at)] {
        for (what, repl) in accept_shapes {
            decode(&splice(at, repl)).unwrap_or_else(|e| {
                panic!(
                    "{what} inside {level} unknown subtree must still \
                     decode, got {e:?}"
                )
            });
        }
    }
}
