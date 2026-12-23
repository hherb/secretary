//! Rust twins of conformance Section RTS check 5 (#641): two-fault record
//! bodies whose reported error depends on [`decode`]'s phase order.
//!
//! **Parity, not spec.** `docs/vault-format.md` §6.3 fixes no report order
//! (#668), so no committed seed carries two faults. These bodies pin the order
//! `record::decode` shares with `conformance.py`'s `py_decode_record` by design:
//! the byte walk, the top-level map, each entry's key type, repeat and value in
//! wire order, missing required keys, canonical form last. Section RTS pins
//! Python's side; this module pins Rust's, so a reorder on either side reds a
//! test in its own language rather than surfacing only in a local full-corpus
//! replay.
//!
//! **Each test proves its body discriminates.** A two-fault body pins an order
//! only if its faults, each alone, name DIFFERENT errors. Every test therefore
//! asserts a control for each of its two faults beside the two-fault body. The
//! one exception is the truncated-key row, which Section RTS keeps as a
//! regression pin: ciborium's parse meets the truncation before any key is
//! read, whatever the order.
//!
//! Most controls are single-fault bodies, built on `login.cbor` or from named
//! RFC 8949 bytes. Two are not single-fault: `repeat_alone` and
//! `non_text_key_alone` are bare maps that also lack every required record
//! key. They still name the error their test needs, because a
//! repeated key and a non-text key are reported before any missing key.
//!
//! Bodies are built from the committed `login.cbor` seed by value surgery, or
//! from named RFC 8949 bytes; none needs key material of its own.

use ciborium::Value;

use crate::cbor::{CborErrorKind, CborFault};
use crate::vault::record::{decode, RecordError};
use crate::vault::record_test_bytes::{LOGIN_RECORD, MAP_1, UINT_0, UNDEFINED};

// RFC 8949 initial bytes, named for the shape each plants (more in
// `record_test_bytes`).
const UINT_1: u8 = 0x01;
const TEXT_3: u8 = 0x63;
const ARRAY_1: u8 = 0x81;
const MAP_2: u8 = 0xa2;
const TAG_1: u8 = 0xc1;
const NULL: u8 = 0xf6;
const FLOAT16: u8 = 0xf9;
/// A text payload byte standing after a head that declared three.
const LONE_PAYLOAD_BYTE: u8 = 0xff;
const TRAILING_BYTE: u8 = 0x00;
/// Offsets the walk reports, as positions in the bodies below.
const SECOND_ITEM_AT: usize = 1;
const MAP_1_VALUE_AT: usize = 2;
const MAP_2_SECOND_KEY_AT: usize = 3;

const KEY_RECORD_UUID: &str = "record_uuid";
const KEY_RECORD_TYPE: &str = "record_type";
const KEY_LAST_MOD_MS: &str = "last_mod_ms";
const KEY_FIELDS: &str = "fields";
/// The field of `login.cbor` the field-level bodies edit.
const EDITED_FIELD: &str = "username";
const KEY_VALUE: &str = "value";
const KEY_LAST_MOD: &str = "last_mod";
/// An unknown key; an unknown value is vetted by the walk and nothing else.
const UNKNOWN_KEY: &str = "unknown_extension";
const TEXT_WHERE_BYTES_BELONG: &str = "text";

fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).expect("encode a test value");
    out
}

fn login_entries() -> Vec<(Value, Value)> {
    match ciborium::de::from_reader(LOGIN_RECORD).expect("login.cbor parses") {
        Value::Map(entries) => entries,
        other => panic!("login.cbor is not a map: {other:?}"),
    }
}

fn is_key(entry: &(Value, Value), key: &str) -> bool {
    matches!(&entry.0, Value::Text(k) if k == key)
}

fn without(entries: Vec<(Value, Value)>, key: &str) -> Vec<(Value, Value)> {
    entries.into_iter().filter(|e| !is_key(e, key)).collect()
}

fn with_value(entries: Vec<(Value, Value)>, key: &str, value: Value) -> Vec<(Value, Value)> {
    entries
        .into_iter()
        .map(|(k, v)| {
            let replace = matches!(&k, Value::Text(t) if t == key);
            (k, if replace { value.clone() } else { v })
        })
        .collect()
}

/// `login.cbor` plus an unknown key whose value is the raw bytes `raw`,
/// spliced over a `null` placeholder in the LAST position.
fn login_with_raw_unknown_value(raw: &[u8]) -> Vec<u8> {
    let mut entries = login_entries();
    entries.push((Value::Text(UNKNOWN_KEY.into()), Value::Null));
    let mut body = encode(&Value::Map(entries));
    assert_eq!(body.pop(), Some(NULL), "the placeholder is the last byte");
    body.extend_from_slice(raw);
    body
}

/// `entries` with `EDITED_FIELD`'s own map rewritten by `edit`.
fn with_edited_field(
    entries: Vec<(Value, Value)>,
    edit: impl Fn(Vec<(Value, Value)>) -> Vec<(Value, Value)>,
) -> Vec<(Value, Value)> {
    entries
        .into_iter()
        .map(|(k, v)| {
            if !matches!(&k, Value::Text(t) if t == KEY_FIELDS) {
                return (k, v);
            }
            let Value::Map(fields) = v else {
                panic!("login.cbor's fields is not a map")
            };
            let fields = fields
                .into_iter()
                .map(|(name, field)| match (&name, field) {
                    (Value::Text(n), Value::Map(f)) if n == EDITED_FIELD => {
                        (name, Value::Map(edit(f)))
                    }
                    (_, field) => (name, field),
                })
                .collect();
            (k, Value::Map(fields))
        })
        .collect()
}

fn syntax_at(offset: usize) -> CborFault {
    CborFault {
        kind: CborErrorKind::Syntax,
        offset: Some(offset),
    }
}

#[test]
fn a_wrong_type_beside_a_missing_key_reports_the_wrong_type() {
    let wrong = Value::Text(TEXT_WHERE_BYTES_BELONG.into());
    let both = encode(&Value::Map(with_value(
        without(login_entries(), KEY_LAST_MOD_MS),
        KEY_RECORD_UUID,
        wrong.clone(),
    )));
    let type_alone = encode(&Value::Map(with_value(
        login_entries(),
        KEY_RECORD_UUID,
        wrong,
    )));
    let missing_alone = encode(&Value::Map(without(login_entries(), KEY_LAST_MOD_MS)));

    assert!(matches!(
        decode(&type_alone),
        Err(RecordError::WrongType {
            field: KEY_RECORD_UUID,
            ..
        })
    ));
    assert!(matches!(
        decode(&missing_alone),
        Err(RecordError::MissingField {
            field: KEY_LAST_MOD_MS
        })
    ));
    assert!(matches!(
        decode(&both),
        Err(RecordError::WrongType {
            field: KEY_RECORD_UUID,
            ..
        })
    ));
}

#[test]
fn a_repeated_key_whose_second_copy_is_a_float_reports_rule_four() {
    let record_type = encode(&Value::Text(KEY_RECORD_TYPE.into()));
    let t = encode(&Value::Text("t".into()));
    let float16_zero = [FLOAT16, UINT_0, UINT_0];
    let mut both = vec![MAP_2];
    both.extend_from_slice(&record_type);
    both.extend_from_slice(&t);
    both.extend_from_slice(&record_type);
    both.extend_from_slice(&float16_zero);

    let mut repeat_alone = vec![MAP_2];
    for part in [&record_type, &t, &record_type, &t] {
        repeat_alone.extend_from_slice(part);
    }
    let float_alone = login_with_raw_unknown_value(&float16_zero);

    assert!(matches!(
        decode(&repeat_alone),
        Err(RecordError::DuplicateKey {
            field: "<record>",
            index: 1
        })
    ));
    assert!(matches!(
        decode(&float_alone),
        Err(RecordError::FloatRejected { field: "<root>" })
    ));
    assert!(matches!(
        decode(&both),
        Err(RecordError::FloatRejected { field: "<root>" })
    ));
}

/// Section RTS's regression pin, so no single-fault controls: the walk and
/// ciborium's parse alike meet the truncated second key before any key type
/// is read, so no reordering of the later phases moves this report.
#[test]
fn a_truncated_key_behind_a_non_text_key_reports_malformed_cbor() {
    let body = [MAP_2, UINT_1, UINT_0, TEXT_3, LONE_PAYLOAD_BYTE];
    assert!(matches!(
        decode(&body),
        Err(RecordError::CborDecode(CborFault {
            kind: CborErrorKind::Io,
            offset: Some(MAP_2_SECOND_KEY_AT),
        }))
    ));
}

#[test]
fn a_schema_fault_followed_by_trailing_bytes_reports_the_schema_fault() {
    let missing_alone = encode(&Value::Map(without(login_entries(), KEY_LAST_MOD_MS)));
    let mut both = missing_alone.clone();
    both.push(TRAILING_BYTE);
    let mut trailing_alone = LOGIN_RECORD.to_vec();
    trailing_alone.push(TRAILING_BYTE);

    assert!(matches!(
        decode(&trailing_alone),
        Err(RecordError::NonCanonicalEncoding)
    ));
    assert!(matches!(
        decode(&missing_alone),
        Err(RecordError::MissingField {
            field: KEY_LAST_MOD_MS
        })
    ));
    assert!(matches!(
        decode(&both),
        Err(RecordError::MissingField {
            field: KEY_LAST_MOD_MS
        })
    ));
}

#[test]
fn a_non_map_top_level_item_holding_a_malformed_item_reports_malformed_cbor() {
    let both = [ARRAY_1, UNDEFINED];
    let not_a_map_alone = [ARRAY_1, UINT_0];
    let undefined_alone = login_with_raw_unknown_value(&[UNDEFINED]);

    assert!(matches!(
        decode(&not_a_map_alone),
        Err(RecordError::NotAMap)
    ));
    assert!(matches!(
        decode(&undefined_alone),
        Err(RecordError::CborDecode(CborFault {
            kind: CborErrorKind::Syntax,
            ..
        }))
    ));
    assert!(matches!(
        decode(&both),
        Err(RecordError::CborDecode(fault)) if fault == syntax_at(SECOND_ITEM_AT)
    ));
}

#[test]
fn a_non_text_key_whose_value_is_malformed_reports_malformed_cbor() {
    let both = [MAP_1, UINT_1, UNDEFINED];
    let non_text_key_alone = [MAP_1, UINT_1, UINT_0];
    let undefined_alone = login_with_raw_unknown_value(&[UNDEFINED]);

    assert!(matches!(
        decode(&non_text_key_alone),
        Err(RecordError::NonTextKey)
    ));
    assert!(matches!(
        decode(&undefined_alone),
        Err(RecordError::CborDecode(CborFault {
            kind: CborErrorKind::Syntax,
            ..
        }))
    ));
    assert!(matches!(
        decode(&both),
        Err(RecordError::CborDecode(fault)) if fault == syntax_at(MAP_1_VALUE_AT)
    ));
}

#[test]
fn a_tag_wrapping_an_otherwise_valid_record_map_reports_rule_four() {
    let mut both = vec![TAG_1];
    both.extend_from_slice(LOGIN_RECORD);
    let not_a_map_alone = [ARRAY_1, UINT_0];
    let tag_alone = login_with_raw_unknown_value(&[TAG_1, UINT_0]);

    assert!(decode(LOGIN_RECORD).is_ok(), "the wrapped map is valid");
    assert!(matches!(
        decode(&not_a_map_alone),
        Err(RecordError::NotAMap)
    ));
    assert!(matches!(decode(&tag_alone), Err(RecordError::TagRejected)));
    assert!(matches!(decode(&both), Err(RecordError::TagRejected)));
}

/// Inside one field, as at the top level: values are checked as each key is
/// read, and the field's missing keys only after its loop. Field-level twin of
/// `a_wrong_type_beside_a_missing_key_reports_the_wrong_type` (PR #673 review:
/// only top-level bodies pinned the order).
#[test]
fn a_field_missing_a_key_beside_a_wrong_typed_field_value_reports_the_wrong_type() {
    let wrong = Value::Text(TEXT_WHERE_BYTES_BELONG.into());
    let both = encode(&Value::Map(with_edited_field(login_entries(), |f| {
        with_value(without(f, KEY_VALUE), KEY_LAST_MOD, wrong.clone())
    })));
    let type_alone = encode(&Value::Map(with_edited_field(login_entries(), |f| {
        with_value(f, KEY_LAST_MOD, wrong.clone())
    })));
    let missing_alone = encode(&Value::Map(with_edited_field(login_entries(), |f| {
        without(f, KEY_VALUE)
    })));

    assert!(matches!(
        decode(&type_alone),
        Err(RecordError::WrongType {
            field: KEY_LAST_MOD,
            ..
        })
    ));
    assert!(matches!(
        decode(&missing_alone),
        Err(RecordError::MissingField { field: KEY_VALUE })
    ));
    assert!(matches!(
        decode(&both),
        Err(RecordError::WrongType {
            field: KEY_LAST_MOD,
            ..
        })
    ));
}

/// `fields` is decoded where it sits on the wire, in full, before any later
/// top-level key is read. Canonical order puts `fields` ahead of
/// `record_uuid`, so a missing key inside a field outranks a wrong-typed
/// `record_uuid`; a reader that decoded the nested maps after the top-level
/// loop would name the wrong type instead (PR #673 review).
#[test]
fn a_fault_inside_a_field_outranks_a_later_top_level_wrong_type() {
    let wrong = Value::Text(TEXT_WHERE_BYTES_BELONG.into());
    let both = encode(&Value::Map(with_value(
        with_edited_field(login_entries(), |f| without(f, KEY_VALUE)),
        KEY_RECORD_UUID,
        wrong.clone(),
    )));
    let nested_alone = encode(&Value::Map(with_edited_field(login_entries(), |f| {
        without(f, KEY_VALUE)
    })));
    let top_alone = encode(&Value::Map(with_value(
        login_entries(),
        KEY_RECORD_UUID,
        wrong,
    )));

    assert!(matches!(
        decode(&nested_alone),
        Err(RecordError::MissingField { field: KEY_VALUE })
    ));
    assert!(matches!(
        decode(&top_alone),
        Err(RecordError::WrongType {
            field: KEY_RECORD_UUID,
            ..
        })
    ));
    assert!(matches!(
        decode(&both),
        Err(RecordError::MissingField { field: KEY_VALUE })
    ));
}

/// Every `#[test]` above that twins a Section RTS check 5 `record` row
/// (#705). Deleting a twin is a compile error until its row goes too, and
/// then [`every_python_ordering_row_has_its_rust_twin`] reds against the
/// count the Python builder is held to. The census also RUNS every twin, so
/// a removed `#[test]` or an added `#[ignore]` cannot leave one unrun.
const ORDER_TWINS: &[fn()] = &[
    a_wrong_type_beside_a_missing_key_reports_the_wrong_type,
    a_repeated_key_whose_second_copy_is_a_float_reports_rule_four,
    a_truncated_key_behind_a_non_text_key_reports_malformed_cbor,
    a_schema_fault_followed_by_trailing_bytes_reports_the_schema_fault,
    a_non_map_top_level_item_holding_a_malformed_item_reports_malformed_cbor,
    a_non_text_key_whose_value_is_malformed_reports_malformed_cbor,
    a_tag_wrapping_an_otherwise_valid_record_map_reports_rule_four,
    a_field_missing_a_key_beside_a_wrong_typed_field_value_reports_the_wrong_type,
    a_fault_inside_a_field_outranks_a_later_top_level_wrong_type,
];

#[test]
fn every_python_ordering_row_has_its_rust_twin() {
    ORDER_TWINS.iter().for_each(|twin| twin());
    assert_eq!(
        ORDER_TWINS.len(),
        crate::vault::ordering_case_counts::ordering_case_count("record"),
        "ordering_case_counts.json's record count is not this module's twin count"
    );
}
