//! `decode_plaintext` runs the well-formedness walk first (#666).

use super::*;

/// A block plaintext carrying one unknown key whose value is `planted`.
/// The walk runs before any key is interpreted, so the map needs no valid
/// block fields for these tests; the control below proves the SPLICE is
/// what the other tests exercise, not the missing fields.
fn block_plaintext_with_unknown_value(planted: &[u8]) -> Vec<u8> {
    let mut body = vec![0xa1];
    ciborium::ser::into_writer(&ciborium::Value::Text("zz_future".into()), &mut body).unwrap();
    body.extend_from_slice(planted);
    body
}

/// The first three rows are shapes `ciborium` ACCEPTS, so before #666 they
/// reached the parsed-tree checks and were reported under a later rule.
/// The fourth, invalid UTF-8, is NOT one of them — `ciborium` has always
/// rejected it as `malformed_cbor`, so that row is a pre-existing
/// regression pin rather than something #666 changed. Its manifest twin
/// says the same; without the note a reader counts four discriminating
/// rows where there are three.
#[test]
fn a_block_plaintext_that_is_not_well_formed_is_reported_as_malformed_cbor() {
    for (label, planted) in [
        ("undefined", &[0xf7u8][..]),
        ("two-byte simple", &[0xf8, 0x15][..]),
        (
            "nested indefinite chunk",
            &[0x5f, 0x5f, 0x41, 0x61, 0xff, 0xff][..],
        ),
        ("invalid UTF-8 text", &[0x61, 0xff][..]),
    ] {
        let body = block_plaintext_with_unknown_value(planted);
        match decode_plaintext(&body) {
            Err(BlockError::CborDecode(_)) => {}
            other => panic!("{label}: expected CborDecode, got {other:?}"),
        }
    }
}

#[test]
fn a_narrow_bignum_in_a_block_plaintext_is_reported_as_a_rule_4_tag() {
    let body = block_plaintext_with_unknown_value(&[0xc2, 0x41, 0x01]);
    assert!(
        matches!(decode_plaintext(&body), Err(BlockError::TagRejected)),
        "expected TagRejected"
    );
}

#[test]
fn a_block_plaintext_well_formedness_fault_outranks_an_earlier_rule_4_fault() {
    for (label, planted) in [
        ("tag then undefined", &[0x82u8, 0xc2, 0x41, 0x01, 0xf7][..]),
        ("float then undefined", &[0x82, 0xf9, 0x00, 0x00, 0xf7][..]),
    ] {
        let body = block_plaintext_with_unknown_value(planted);
        match decode_plaintext(&body) {
            Err(BlockError::CborDecode(_)) => {}
            other => panic!("{label}: expected CborDecode, got {other:?}"),
        }
    }
}

/// The control. A benign value makes the SAME body fail on a missing
/// required block field, NOT on CBOR structure — which is what shows the
/// tests above are exercising the walk rather than the schema.
///
/// It names the EXACT variant rather than accepting any non-`CborDecode`
/// error (PR #689 review). `Err(_)` was satisfied by a decoder that
/// answered `TagRejected` for every body, which would also have satisfied
/// `a_narrow_bignum_in_a_block_plaintext_is_reported_as_a_rule_4_tag` —
/// so the pair proved nothing together. The manifest twin asserts full
/// acceptance, which is stronger still; this splice cannot decode (it
/// carries no required field), so naming the first missing field is the
/// strongest control available here.
#[test]
fn the_same_block_splice_with_a_benign_value_fails_on_schema_not_structure() {
    let body = block_plaintext_with_unknown_value(&[0x00]);
    match decode_plaintext(&body) {
        Err(BlockError::MissingField { .. }) => {}
        other => panic!("expected MissingField on a benign splice, got {other:?}"),
    }
}
