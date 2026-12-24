//! Round-trip, `UnknownValue` API and error-mapping tests.

use crate::vault::record::test_support::*;
use crate::vault::record::*;

use crate::vault::canonical::{canonical_sort_entries, CanonicalError};

mod forward_compat;

// ---- Round-trip / encode-decode equivalence --------------------------

#[test]
fn smoke_encode_decode_roundtrip() {
    let r = sample_record();
    let bytes = encode(&r).expect("encode");
    let parsed = decode(bytes.expose()).expect("decode");
    assert_eq!(parsed, r);
    let bytes_again = encode(&parsed).expect("re-encode");
    assert_eq!(bytes, bytes_again, "encode is deterministic");
}

#[test]
fn roundtrip_full_record() {
    // Every field populated: two `fields` (one Text, one Bytes),
    // multiple tags, tombstone = true.
    let mut fields = BTreeMap::new();
    fields.insert(
        "username".to_string(),
        dummy_field(RecordFieldValue::Text("alice".into()), 1_714_060_800_000),
    );
    fields.insert(
        "totp_seed".to_string(),
        dummy_field(
            RecordFieldValue::Bytes(vec![0x11; 32].into()),
            1_714_060_800_001,
        ),
    );
    let record = Record {
        record_uuid: [0x42; RECORD_UUID_LEN],
        record_type: "login".to_string(),
        fields,
        tags: vec!["work".into(), "secret".into()],
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_010,
        tombstone: true,
        // §11.5 invariant: tombstone == true ⇒ tombstoned_at_ms ==
        // last_mod_ms. The wire-form round-trip exercises the
        // explicit-u64 encode path for tombstoned_at_ms; the
        // absent-when-zero path is covered by the dedicated
        // round-trip tests on `dummy_record`.
        tombstoned_at_ms: 1_714_060_800_010,
        unknown: BTreeMap::new(),
    };

    let bytes = encode(&record).expect("encode full record");
    let parsed = decode(bytes.expose()).expect("decode full record");
    assert_eq!(parsed, record);
    let bytes_again = encode(&parsed).expect("re-encode");
    assert_eq!(bytes, bytes_again, "round-trip is bit-identical");
}

#[test]
fn roundtrip_minimal_record() {
    // Empty fields, empty tags, tombstone = false.
    let r = dummy_record();
    let bytes = encode(&r).expect("encode minimal");
    let parsed = decode(bytes.expose()).expect("decode minimal");
    assert_eq!(parsed, r);
    let bytes_again = encode(&parsed).expect("re-encode minimal");
    assert_eq!(
        bytes, bytes_again,
        "minimal record round-trips bit-identically"
    );
}

#[test]
fn roundtrip_custom_record_type() {
    let mut r = dummy_record();
    r.record_type = "weird_future_type".to_string();
    let bytes = encode(&r).expect("encode custom type");
    let parsed = decode(bytes.expose()).expect("decode custom type");
    assert_eq!(parsed, r);
    let bytes_again = encode(&parsed).expect("re-encode");
    assert_eq!(bytes, bytes_again);
}

#[test]
fn roundtrip_bytes_value() {
    // A non-empty 32-byte payload (e.g. a parsed TOTP seed).
    let mut r = dummy_record();
    let mut fields = BTreeMap::new();
    let totp_seed: Vec<u8> = (0..32).collect();
    fields.insert(
        "totp_seed".to_string(),
        dummy_field(RecordFieldValue::Bytes(totp_seed.clone().into()), 7),
    );
    r.fields = fields;

    let bytes = encode(&r).expect("encode bytes value");
    let parsed = decode(bytes.expose()).expect("decode bytes value");
    assert_eq!(parsed, r);
    match parsed
        .fields
        .get("totp_seed")
        .expect("totp_seed present")
        .value
        .clone()
    {
        RecordFieldValue::Bytes(b) => assert_eq!(b.expose(), totp_seed.as_slice()),
        other => panic!("expected Bytes, got {other:?}"),
    }
    let bytes_again = encode(&parsed).expect("re-encode");
    assert_eq!(bytes, bytes_again);
}

#[test]
fn roundtrip_text_value_with_unicode() {
    let mut r = dummy_record();
    let mut fields = BTreeMap::new();
    // Multi-byte UTF-8: emoji + CJK + Latin-1 supplements.
    let payload = "пароль-🔐-密码-naïve";
    fields.insert(
        "password".to_string(),
        dummy_field(RecordFieldValue::Text(payload.into()), 9),
    );
    r.fields = fields;

    let bytes = encode(&r).expect("encode unicode");
    let parsed = decode(bytes.expose()).expect("decode unicode");
    assert_eq!(parsed, r);
    match parsed
        .fields
        .get("password")
        .expect("password present")
        .value
        .clone()
    {
        RecordFieldValue::Text(s) => assert_eq!(s.expose(), payload),
        other => panic!("expected Text, got {other:?}"),
    }
    let bytes_again = encode(&parsed).expect("re-encode");
    assert_eq!(bytes, bytes_again);
}

// ---- Direct UnknownValue API -----------------------------------------

#[test]
fn unknown_value_round_trip() {
    // Construct from a small canonical CBOR map, then re-emit; bytes
    // must match.
    let entries = vec![
        (Value::Text("a".into()), Value::Integer(1u64.into())),
        (Value::Text("b".into()), Value::Text("two".into())),
    ];
    let sorted = canonical_sort_entries(&entries).expect("sort");
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(sorted), &mut bytes).expect("encode test map");

    let uv = UnknownValue::from_canonical_cbor(&bytes)
        .expect("from_canonical_cbor accepts canonical map");
    // Typed binding (#900): the re-encoding of a forward-compat subtree is
    // decrypted content, so it must leave in a wiping wrapper.
    let bytes_again: SecretBytes = uv.to_canonical_cbor().expect("to_canonical_cbor");
    assert_eq!(
        bytes.as_slice(),
        bytes_again.expose(),
        "UnknownValue round-trip is bit-identical for canonical input"
    );
    // The fill went into the pre-reserved buffer: a grown capacity would
    // mean `into_writer` reallocated and freed an unwiped block.
    assert_eq!(
        bytes_again.capacity(),
        crate::vault::canonical::cbor_size_bound(uv.as_value()),
        "to_canonical_cbor must fill its reserved buffer without growing it"
    );
}

/// `UnknownValue::from_canonical_cbor` must parse through
/// `cbor::from_secret_reader`, whose scratch buffer holds a copy of
/// this forward-compat unknown subtree — plaintext this version cannot
/// interpret but must still not leave staged in `ciborium`'s own frame
/// (#561).
#[test]
fn unknown_value_from_canonical_cbor_wipes_the_parser_scratch_buffer() {
    let entries = vec![
        (Value::Text("a".into()), Value::Integer(1u64.into())),
        (Value::Text("b".into()), Value::Text("two".into())),
    ];
    let sorted = canonical_sort_entries(&entries).expect("sort");
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(sorted), &mut bytes).expect("encode test map");

    let before = crate::cbor::wipe_calls();
    let _uv = UnknownValue::from_canonical_cbor(&bytes)
        .expect("from_canonical_cbor accepts canonical map");
    let after = crate::cbor::wipe_calls();

    // One wipe: `from_secret_reader`'s own `CborScratch::drop`.
    // `UnknownValue` wraps its parsed `Value` directly — `Ok(UnknownValue(
    // parsed))` — with no `SecretValueTree` wrap around it (see the
    // module-level note that `UnknownValue` has no `Zeroize` impl of its
    // own), so there is no second, tree-level wipe on this path the way
    // `decode` has.
    assert_eq!(
        after - before,
        1,
        "expected exactly 1 wipe on the UnknownValue::from_canonical_cbor path"
    );
}

/// The REJECT path must wipe the parsed tree too (#575 review). The
/// test above covers only the success path, where the tree becomes the
/// return value; on a float/tag rejection the tree is dropped instead,
/// and `UnknownValue` has no `Zeroize` impl, so an ordinary drop leaves
/// every payload intact.
///
/// Exact count, and the exactness is the point: `before + 1` (the
/// unconditional `CborScratch` wipe alone) is what this test asserted
/// before the fix, so a `> before` form — or a `+ 1` — would pass with
/// the `wipe_leaked_value` call deleted. Verified by mutation: removing
/// that call from `from_canonical_cbor` makes this test fail with
/// `2 != 1` while `unknown_value_from_canonical_cbor_wipes_the_parser_
/// scratch_buffer` above stays green.
#[test]
fn unknown_value_from_canonical_cbor_wipes_its_tree_on_the_reject_path() {
    // A map carrying a secret-looking byte payload beside the float that
    // triggers the rejection, so the tree being dropped is not empty.
    let entries = vec![
        (
            Value::Text("a".into()),
            Value::Bytes(b"amex-cvv-4111111111111111".to_vec()),
        ),
        (Value::Text("b".into()), Value::Float(1.5)),
    ];
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut bytes).expect("encode test map");

    let before = crate::cbor::wipe_calls();
    let err = UnknownValue::from_canonical_cbor(&bytes)
        .expect_err("a float must be rejected by from_canonical_cbor");
    let after = crate::cbor::wipe_calls();

    assert!(
        matches!(err, RecordError::FloatRejected { .. }),
        "expected FloatRejected, got {err:?}"
    );
    // Two wipes: `from_secret_reader`'s own `CborScratch::drop`, plus the
    // `wipe_leaked_value` on the tree the rejection discards.
    assert_eq!(
        after - before,
        2,
        "expected exactly 2 wipes on the reject path (scratch + the \
         discarded tree) — the reject path dropped its parsed tree unwiped"
    );
}

#[test]
fn unknown_value_rejects_floats() {
    // A CBOR float value at the top level.
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Float(1.5), &mut bytes).expect("encode float");
    let err =
        UnknownValue::from_canonical_cbor(&bytes).expect_err("UnknownValue must reject floats");
    assert!(
        matches!(err, RecordError::FloatRejected { field: "<unknown>" }),
        "expected FloatRejected {{ field: \"<unknown>\" }}, got {err:?}"
    );
}

#[test]
fn unknown_value_rejects_tags() {
    // A tagged value at the top level.
    let tagged = Value::Tag(0, Box::new(Value::Text("2024-04-25T00:00:00Z".into())));
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&tagged, &mut bytes).expect("encode tagged");
    let err = UnknownValue::from_canonical_cbor(&bytes).expect_err("UnknownValue must reject tags");
    assert!(
        matches!(err, RecordError::TagRejected),
        "expected TagRejected, got {err:?}"
    );
}

/// The ciborium message must not survive into a core error. Today it does:
/// ciborium's Display is its Debug form, so `Semantic(_, msg)` prints `msg`.
#[test]
fn cbor_decode_error_carries_a_classified_fault_not_upstream_text() {
    // Truncated CBOR: a map header promising two entries, with none.
    let truncated: &[u8] = &[0xA2];

    let err = decode(truncated).expect_err("truncated CBOR must be rejected");

    let RecordError::CborDecode(fault) = err else {
        panic!("expected CborDecode, got {err:?}");
    };
    // A syntax/EOF failure classifies as Io or Syntax depending on how
    // ciborium surfaces a short read; both are data-free. Assert the
    // property that matters rather than pinning the arm.
    assert!(
        matches!(
            fault.kind,
            crate::cbor::CborErrorKind::Io | crate::cbor::CborErrorKind::Syntax
        ),
        "unexpected kind {:?}",
        fault.kind
    );

    // Shape alone (a `CborFault` payload) does not prove the upstream
    // message was discarded — a `CborFault` could theoretically be
    // built from a stringified source elsewhere. Assert on rendered
    // content: neither Display nor Debug of the resulting `RecordError`
    // may contain ciborium's Debug-form variant names, which is the
    // observable signature of a passthrough (`ciborium`'s `Display` is
    // its `Debug` form, so a leaked message would show up as one of
    // these substrings).
    let rendered_display = format!("{err}");
    let rendered_debug = format!("{err:?}");
    for leak_marker in ["Semantic(", "Syntax(", "RecursionLimitExceeded", "Io("] {
        assert!(
            !rendered_display.contains(leak_marker),
            "Display leaked ciborium's Debug-form marker {leak_marker:?}: {rendered_display}"
        );
        assert!(
            !rendered_debug.contains(leak_marker),
            "Debug leaked ciborium's Debug-form marker {leak_marker:?}: {rendered_debug}"
        );
    }
}

/// `From<CanonicalError> for RecordError` must preserve both fields of
/// `CapacityBoundExceeded` unchanged (#547 round 2, N4). The error path
/// itself is unreachable by construction on today's `Value` variant set
/// (see `size.rs`'s tests), which is why this constructs the
/// `CanonicalError` directly rather than driving it through
/// `encode_canonical_map` — but the `From` mapping is ordinary code with
/// no such excuse, and had zero coverage before this test.
#[test]
fn canonical_error_capacity_bound_exceeded_maps_to_record_error() {
    let err = CanonicalError::CapacityBoundExceeded {
        actual: 42,
        bound: 17,
    };
    match RecordError::from(err) {
        RecordError::CanonicalSizeBoundExceeded { actual, bound } => {
            assert_eq!(actual, 42);
            assert_eq!(bound, 17);
        }
        other => panic!("expected CanonicalSizeBoundExceeded, got {other:?}"),
    }
}
/// `From<CanonicalError> for RecordError` must carry `DuplicateKey`'s ordinal
/// through unchanged (#586). Same standing as the test above: the
/// mapping is ordinary code, and every sibling arm has a
/// direct-construction test precisely because a mis-mapped or
/// value-dropping arm leaves the whole workspace green.
#[test]
fn canonical_error_duplicate_key_maps_to_record_error() {
    match RecordError::from(CanonicalError::DuplicateKey { index: 3 }) {
        RecordError::CanonicalDuplicateKey { index } => assert_eq!(index, 3),
        other => panic!("expected CanonicalDuplicateKey, got {other:?}"),
    }
}
