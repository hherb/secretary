//! The two-fault card bodies and the surgery helpers that build them, split
//! out of `card_order_tests` when #702's builders and fixture I/O took it
//! past the 500-line threshold. [`CASES`] is the ONLY place a two-fault body
//! is built; `core/tests/data/card_order_kat.json` holds what it builds.

use ciborium::Value;

use crate::identity::card::{CardError, ContactCard};

/// A canonical card every surgery starts from.
pub(super) const WITH_SIGS: &[u8] =
    include_bytes!("../../../fuzz/seeds/contact_card/with_sigs.cbor");

/// A byte appended past the last committed byte of a canonical body.
pub(super) const TRAILING_BYTE: u8 = 0x00;

const KEY_CARD_VERSION: &str = "card_version";
pub(super) const KEY_DISPLAY_NAME: &str = "display_name";
pub(super) const KEY_CREATED_AT: &str = "created_at";
pub(super) const KEY_X25519_PK: &str = "x25519_pk";

pub(super) fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).expect("encode a test value");
    out
}

pub(super) fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

pub(super) fn with_sigs_entries() -> Vec<(Value, Value)> {
    match ciborium::de::from_reader(WITH_SIGS).expect("with_sigs.cbor parses") {
        Value::Map(entries) => entries,
        other => panic!("with_sigs.cbor is not a map: {other:?}"),
    }
}

fn is_key(entry: &(Value, Value), key: &str) -> bool {
    matches!(&entry.0, Value::Text(k) if k == key)
}

pub(super) fn with_value(
    entries: Vec<(Value, Value)>,
    key: &str,
    value: Value,
) -> Vec<(Value, Value)> {
    entries
        .into_iter()
        .map(|(k, v)| {
            let replace = matches!(&k, Value::Text(t) if t == key);
            (k, if replace { value.clone() } else { v })
        })
        .collect()
}

/// The entry for `key`, immediately followed by a second copy whose value is
/// `second_value` — the only way to plant a repeat, since a `Vec<(Value,
/// Value)>` built from a map has no repeats to begin with.
pub(super) fn with_key_repeated(
    entries: Vec<(Value, Value)>,
    key: &str,
    second_value: Value,
) -> Vec<(Value, Value)> {
    let at = entries
        .iter()
        .position(|e| is_key(e, key))
        .unwrap_or_else(|| panic!("no entry for key {key}"));
    let mut out = entries;
    let repeat = (out[at].0.clone(), second_value);
    out.insert(at + 1, repeat);
    out
}

pub(super) fn without_key(entries: Vec<(Value, Value)>, key: &str) -> Vec<(Value, Value)> {
    entries.into_iter().filter(|e| !is_key(e, key)).collect()
}

pub(super) fn bad_version_entries() -> Vec<(Value, Value)> {
    with_value(
        with_sigs_entries(),
        KEY_CARD_VERSION,
        Value::Integer(2.into()),
    )
}

pub(super) fn decode(bytes: &[u8]) -> Result<ContactCard, CardError> {
    ContactCard::from_canonical_cbor(bytes)
}

// ---------------------------------------------------------------------------
// Raw-byte splicing: `ciborium::Value` has no constructor for RFC 8949's
// simple value 23 (`undefined`) or for a non-shortest-form integer head — its
// serializer always emits shortest form. Mirrors
// `rule_token_seeds_helpers::contact_card`'s own raw splice helpers.
// ---------------------------------------------------------------------------

type RawEntry = (Vec<u8>, Vec<u8>);

pub(super) fn raw_entries(bytes: &[u8]) -> Vec<RawEntry> {
    match ciborium::de::from_reader(bytes).expect("a seed map parses") {
        Value::Map(pairs) => pairs.iter().map(|(k, v)| (encode(k), encode(v))).collect(),
        other => panic!("not a map: {other:?}"),
    }
}

pub(super) fn raw_map(entries: &[RawEntry]) -> Vec<u8> {
    assert!(
        entries.len() < 24,
        "stays under a one-byte map head's 24-entry limit"
    );
    let mut out = vec![0xa0 | u8::try_from(entries.len()).expect("checked above")];
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

pub(super) fn raw_with_value(entries: &[RawEntry], key: &str, value: Vec<u8>) -> Vec<RawEntry> {
    let wanted = encode(&text(key));
    entries
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                if *k == wanted {
                    value.clone()
                } else {
                    v.clone()
                },
            )
        })
        .collect()
}

/// `levels` nested one-element arrays wrapping the integer `0`.
fn nested_array(levels: usize) -> Value {
    let mut v = Value::Integer(0.into());
    for _ in 0..levels {
        v = Value::Array(vec![v]);
    }
    v
}

// ---------------------------------------------------------------------------
// The two-fault bodies, one builder each.
// ---------------------------------------------------------------------------

fn wrong_type_beside_deferred_card_version() -> Vec<u8> {
    encode(&Value::Map(with_value(
        bad_version_entries(),
        KEY_DISPLAY_NAME,
        Value::Integer(5.into()),
    )))
}

fn repeated_key_second_copy_wrong_type() -> Vec<u8> {
    encode(&Value::Map(with_key_repeated(
        with_sigs_entries(),
        KEY_CREATED_AT,
        text("bad"),
    )))
}

fn wrong_type_beside_trailing_bytes() -> Vec<u8> {
    let mut out = encode(&Value::Map(with_value(
        with_sigs_entries(),
        KEY_CREATED_AT,
        text("bad"),
    )));
    out.push(TRAILING_BYTE);
    out
}

fn undefined_created_at() -> Vec<u8> {
    raw_map(&raw_with_value(
        &raw_entries(WITH_SIGS),
        KEY_CREATED_AT,
        vec![0xF7],
    ))
}

fn deep_created_at() -> Vec<u8> {
    encode(&Value::Map(with_value(
        with_sigs_entries(),
        KEY_CREATED_AT,
        nested_array(256),
    )))
}

fn float_created_at() -> Vec<u8> {
    encode(&Value::Map(with_value(
        with_sigs_entries(),
        KEY_CREATED_AT,
        Value::Float(0.0),
    )))
}

fn narrow_bignum_created_at() -> Vec<u8> {
    encode(&Value::Map(with_value(
        with_sigs_entries(),
        KEY_CREATED_AT,
        Value::Tag(2, Box::new(Value::Bytes(vec![1]))),
    )))
}

fn bad_card_version_beside_missing_key() -> Vec<u8> {
    encode(&Value::Map(without_key(
        bad_version_entries(),
        KEY_X25519_PK,
    )))
}

type Builder = fn() -> Vec<u8>;

/// Every two-fault body, in `card_order_kat.json`'s row order. The labels are
/// the fixture's keys, and Section RTS's `_CARD_ORDER_ROWS` names the same
/// eight.
pub(super) const CASES: [(&str, Builder); 8] = [
    (
        "wrong_type_beside_deferred_card_version",
        wrong_type_beside_deferred_card_version,
    ),
    (
        "repeated_key_second_copy_wrong_type",
        repeated_key_second_copy_wrong_type,
    ),
    (
        "wrong_type_beside_trailing_bytes",
        wrong_type_beside_trailing_bytes,
    ),
    ("undefined_created_at", undefined_created_at),
    ("deep_created_at", deep_created_at),
    ("float_created_at", float_created_at),
    ("narrow_bignum_created_at", narrow_bignum_created_at),
    (
        "bad_card_version_beside_missing_key",
        bad_card_version_beside_missing_key,
    ),
];

pub(super) const KAT_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/card_order_kat.json"
);

/// `(label, rule, body)` for every row of `card_order_kat.json`, in file
/// order.
pub(super) fn kat_rows() -> Vec<(String, String, Vec<u8>)> {
    let raw = std::fs::read_to_string(KAT_PATH).unwrap_or_else(|e| panic!("read {KAT_PATH}: {e}"));
    let kat: serde_json::Value = serde_json::from_str(&raw).expect("card_order_kat.json parses");
    kat["rows"]
        .as_array()
        .expect("card_order_kat.json has a `rows` array")
        .iter()
        .map(|row| {
            let field = |key: &str| {
                row[key]
                    .as_str()
                    .unwrap_or_else(|| panic!("a row has no string `{key}`: {row}"))
                    .to_owned()
            };
            let body = hex::decode(field("body_hex")).expect("body_hex is hex");
            (field("label"), field("rule"), body)
        })
        .collect()
}

/// The fixture's body for `label` — the bytes Section RTS replays.
pub(super) fn kat_body(label: &str) -> Vec<u8> {
    kat_rows()
        .into_iter()
        .find(|(l, _, _)| l == label)
        .map(|(_, _, body)| body)
        .unwrap_or_else(|| panic!("card_order_kat.json has no row {label:?}"))
}
