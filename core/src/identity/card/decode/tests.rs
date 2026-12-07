use super::*;
use crate::cbor::{CborErrorKind, CborFault};
use crate::identity::card::encode::encode_map;
use crate::identity::card::test_support::fixture_card;

/// Build a card body with one known field's value replaced by raw bytes.
///
/// The card schema has no forward-compat `unknown` bag, so a fault can only
/// be planted in a known field's value — unlike the manifest, where #666's
/// probe planted under an unknown key.
fn card_bytes_with_created_at(raw: &[u8]) -> Vec<u8> {
    let card = fixture_card("probe", 1_714_060_800_000, 0x55, 0x66);
    let base = card.to_canonical_cbor().expect("encode");
    let needle = {
        let mut v = vec![0x6a]; // text(10)
        v.extend_from_slice(b"created_at");
        v
    };
    let at = base
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .expect("created_at key present")
        + needle.len();
    // The value that follows is a u64; find its end by re-encoding the same
    // integer the fixture used.
    let old = {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(
            &ciborium::value::Value::Integer(1_714_060_800_000u64.into()),
            &mut buf,
        )
        .expect("encode created_at");
        buf
    };
    assert_eq!(
        &base[at..at + old.len()],
        old.as_slice(),
        "value layout moved"
    );
    let mut out = base[..at].to_vec();
    out.extend_from_slice(raw);
    out.extend_from_slice(&base[at + old.len()..]);
    out
}

/// A body that is not well-formed is reported as that, ahead of the shape
/// check — `docs/vault-format.md` §4.2's precondition, which §6.2 rule 6
/// cites and which `record::decode` and `decode_manifest` already honour.
///
/// Before #641 `ciborium` parsed the whole item first and read `undefined`
/// and the two-byte simple form as ordinary simple values, so the card
/// answered `Malformed("expected unsigned integer")` where `conformance.py`
/// answered `malformed_cbor` — a pair that is never tolerated.
#[test]
fn a_malformed_body_outranks_the_shape_check() {
    for (label, raw) in [
        ("undefined", vec![0xf7]),
        ("two-byte simple", vec![0xf8, 0x15]),
        (
            "nested indefinite chunk",
            vec![0x7f, 0x7f, 0x61, 0x61, 0xff, 0xff],
        ),
    ] {
        let bytes = card_bytes_with_created_at(&raw);
        let err = ContactCard::from_canonical_cbor(&bytes)
            .expect_err("a non-well-formed body must be rejected");
        assert!(
            matches!(err, CardError::CborDecode(_)),
            "{label}: expected CborDecode, got {err:?}"
        );
    }
}

/// §6.2 rule 4, reported as rule 4 at BOTH bignum widths.
///
/// The narrow one is the sharper row. `ciborium` folds a bignum that fits 64
/// bits into an integer, so before #641 it reached the re-encode comparison
/// and reported `NonCanonicalCbor`; `cbor2` folds it too, so BOTH said
/// "non-canonical" and neither named the tag. Agreement is not conformance.
#[test]
fn a_tag_anywhere_is_reported_as_rule_four() {
    for (label, raw) in [
        ("narrow bignum", vec![0xc2, 0x41, 0x01]),
        ("wide bignum", vec![0xc2, 0x49, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
        ("shareable tag 28", vec![0xd8, 0x1c, 0x00]),
    ] {
        let bytes = card_bytes_with_created_at(&raw);
        let err = ContactCard::from_canonical_cbor(&bytes).expect_err("a tag must be rejected");
        assert!(
            matches!(err, CardError::TagRejected),
            "{label}: expected TagRejected, got {err:?}"
        );
    }
}

/// §6.2 rule 4's other half.
#[test]
fn a_float_anywhere_is_reported_as_rule_four() {
    let bytes = card_bytes_with_created_at(&[0xf9, 0x00, 0x00]);
    let err = ContactCard::from_canonical_cbor(&bytes).expect_err("a float must be rejected");
    assert!(
        matches!(err, CardError::FloatRejected { .. }),
        "expected FloatRejected, got {err:?}"
    );
}

/// The walk answers before `ciborium` runs at all, but this row alone does
/// NOT prove the limit is the walk's rather than `ciborium`'s: `ciborium`
/// 0.2.2 has its own built-in recursion limit, numerically 256, the same
/// value as the v1 spec limit the walk enforces, so a 257-level body is
/// rejected by `ciborium`'s own parse independently of whether the walk
/// runs first (#695 — found by disabling the walk's call and observing
/// this row does not red). 256 levels inside the card map is the card map
/// plus 255 arrays; 257 is one more. What genuinely distinguishes the walk
/// from `ciborium`'s coincidentally-equal limit is
/// `the_walk_paths_charge_a_level_for_a_short_bignum`
/// (`core/tests/nesting_depth_seeds.rs`), whose `paths` array gained this
/// decoder in #698: a bignum tag over a definite byte string of at most
/// 16 bytes is the one shape `ciborium` charges NO level for, so it is
/// the only shape whose verdict moves when the walk is removed.
///
/// This doc named `every_decode_path_enforces_exactly_the_v1_limit`
/// until #698's review measured it. That test charges a level for every
/// shape it builds on every path, so `ciborium` satisfies its card row
/// unaided — it could not have distinguished the two, and before the
/// bignum test was extended, NOTHING in the tree pinned rule 6 on this
/// path (#695).
#[test]
fn the_walk_enforces_the_v1_nesting_limit_on_the_card_path() {
    let at_limit = card_bytes_with_created_at(&{
        let mut v = vec![0x81; 255];
        v.push(0x00);
        v
    });
    let err = ContactCard::from_canonical_cbor(&at_limit)
        .expect_err("a nested array is still the wrong type for created_at");
    assert!(
        !matches!(err, CardError::CborDecode(_)),
        "256 levels must not be refused for DEPTH, got {err:?}"
    );

    let past_limit = card_bytes_with_created_at(&{
        let mut v = vec![0x81; 256];
        v.push(0x00);
        v
    });
    let err = ContactCard::from_canonical_cbor(&past_limit).expect_err("257 levels");
    assert!(
        matches!(
            err,
            CardError::CborDecode(CborFault {
                kind: CborErrorKind::RecursionLimit,
                ..
            })
        ),
        "expected RecursionLimit, got {err:?}"
    );
}

/// Build canonical-CBOR bytes for a card with a hostile `display_name`
/// length, bypassing [`ContactCard::to_canonical_cbor`]'s symmetric
/// cap. Models a peer's wire-format input directly so the decoder can
/// be tested against bytes the local encoder would refuse to produce.
fn oversize_display_name_bytes() -> Vec<u8> {
    let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
    let oversize = "x".repeat(MAX_DISPLAY_NAME_BYTES + 1);
    let entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_CARD_VERSION.into()),
            Value::Integer(u64::from(card.card_version).into()),
        ),
        (
            Value::Text(KEY_CONTACT_UUID.into()),
            Value::Bytes(card.contact_uuid.to_vec()),
        ),
        (Value::Text(KEY_DISPLAY_NAME.into()), Value::Text(oversize)),
        (
            Value::Text(KEY_X25519_PK.into()),
            Value::Bytes(card.x25519_pk.to_vec()),
        ),
        (
            Value::Text(KEY_ML_KEM_768_PK.into()),
            Value::Bytes(card.ml_kem_768_pk.clone()),
        ),
        (
            Value::Text(KEY_ED25519_PK.into()),
            Value::Bytes(card.ed25519_pk.to_vec()),
        ),
        (
            Value::Text(KEY_ML_DSA_65_PK.into()),
            Value::Bytes(card.ml_dsa_65_pk.clone()),
        ),
        (
            Value::Text(KEY_CREATED_AT.into()),
            Value::Integer(card.created_at_ms.into()),
        ),
        (
            Value::Text(KEY_SELF_SIG_ED.into()),
            Value::Bytes(card.self_sig_ed.to_vec()),
        ),
        (
            Value::Text(KEY_SELF_SIG_PQ.into()),
            Value::Bytes(card.self_sig_pq.clone()),
        ),
    ];
    encode_map(&entries)
        .expect("hostile-peer bytes must encode here even though the public encoder refuses them")
}

/// `display_name` is variable-length CBOR text and arrives from
/// untrusted peers (sync). A peer that ships a card whose
/// `display_name` claims, say, 4 GB of text exhausts the recipient's
/// memory before any signature check can run. The parse-layer cap
/// closes that DoS surface.
#[test]
fn from_canonical_cbor_rejects_oversize_display_name() {
    let bytes = oversize_display_name_bytes();
    let err = ContactCard::from_canonical_cbor(&bytes)
        .expect_err("oversize display_name must be rejected on parse");
    assert!(
        matches!(err, CardError::DisplayNameTooLong),
        "expected DisplayNameTooLong, got {err:?}"
    );
}

/// The cap is enforced AT THE PARSE LAYER, not merely by the
/// encode-side backstop — #697, and the reason the test above cannot
/// show it.
///
/// `from_canonical_cbor` ends with its own `to_canonical_cbor()`
/// re-encode, and that path carries a second copy of the same check.
/// Delete the parse-layer check and the body is STILL rejected, with
/// the SAME `DisplayNameTooLong` variant, one phase later — so the
/// variant cannot discriminate and neither can "was it rejected".
/// `docs/threat-model.md` cites these tests as the evidence for
/// crypto-design §6's parse-layer bound, so a non-discriminating test
/// is a citation to nothing.
///
/// PHASE is the discriminator. This body carries the oversize
/// `display_name` AND a wrong-typed `ml_kem_768_pk`, which sorts AFTER
/// `display_name` in canonical key order (12 bytes then 13). With the
/// parse-layer check present the cap fires at `display_name`'s own
/// entry, before the later key is ever read. Remove it and the parse
/// continues, meets the wrong-typed key, and reports THAT instead —
/// the re-encode is never reached. Verified by execution in both
/// directions.
#[test]
fn the_display_name_cap_fires_at_the_parse_layer_not_the_re_encode() {
    let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
    let oversize = "x".repeat(MAX_DISPLAY_NAME_BYTES + 1);
    let mut entries = Vec::new();
    card.push_pre_sig_entries(&mut entries);
    let mut entries: Vec<(Value, Value)> = entries
        .into_iter()
        .map(|(k, v)| {
            let is = |name: &str| k == Value::Text(name.into());
            if is(KEY_DISPLAY_NAME) {
                (k, Value::Text(oversize.clone()))
            } else if is(KEY_ML_KEM_768_PK) {
                // Wrong TYPE, reported by the parse only if it gets there.
                (k, Value::Integer(7.into()))
            } else {
                (k, v)
            }
        })
        .collect();
    entries.push((
        Value::Text(KEY_SELF_SIG_ED.into()),
        Value::Bytes(card.self_sig_ed.to_vec()),
    ));
    entries.push((
        Value::Text(KEY_SELF_SIG_PQ.into()),
        Value::Bytes(card.self_sig_pq.to_vec()),
    ));
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut bytes).expect("encode");

    let err = ContactCard::from_canonical_cbor(&bytes)
        .expect_err("both faults are rejections; the question is WHICH");
    assert!(
        matches!(err, CardError::DisplayNameTooLong),
        "the cap must be reported from the parse layer, ahead of the \
         later-wire-order type fault; got {err:?}"
    );
}

/// Boundary: a `display_name` exactly at the cap must still decode.
/// Pins the off-by-one behaviour of the comparison.
#[test]
fn from_canonical_cbor_accepts_display_name_at_cap() {
    let mut card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
    card.display_name = "y".repeat(MAX_DISPLAY_NAME_BYTES);
    let bytes = card.to_canonical_cbor().expect("encode");
    let parsed =
        ContactCard::from_canonical_cbor(&bytes).expect("display_name at the cap must decode");
    assert_eq!(parsed.display_name.len(), MAX_DISPLAY_NAME_BYTES);
}

/// Build canonical-CBOR bytes for a fully valid card plus one extra map
/// entry under `rogue_key` — models a peer's card carrying a field the
/// §6 schema does not define. Appended last, so its 0-based ordinal is
/// the entry count of a well-formed card (10).
fn card_bytes_with_extra_field(rogue_key: &str) -> Vec<u8> {
    let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
    let mut entries: Vec<(Value, Value)> = Vec::new();
    card.push_pre_sig_entries(&mut entries);
    entries.push((
        Value::Text(KEY_SELF_SIG_ED.into()),
        Value::Bytes(card.self_sig_ed.to_vec()),
    ));
    entries.push((
        Value::Text(KEY_SELF_SIG_PQ.into()),
        Value::Bytes(card.self_sig_pq.clone()),
    ));
    entries.push((
        Value::Text(rogue_key.to_string()),
        Value::Text("payload".into()),
    ));
    encode_map(&entries).expect("hostile-peer bytes must encode with the extra field")
}

/// Build canonical-CBOR bytes for an otherwise-valid card with
/// `missing_key`'s entry removed — models a peer's card omitting a
/// required §6 field.
fn card_bytes_missing(missing_key: &str) -> Vec<u8> {
    let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
    let mut entries: Vec<(Value, Value)> = Vec::new();
    card.push_pre_sig_entries(&mut entries);
    entries.push((
        Value::Text(KEY_SELF_SIG_ED.into()),
        Value::Bytes(card.self_sig_ed.to_vec()),
    ));
    entries.push((
        Value::Text(KEY_SELF_SIG_PQ.into()),
        Value::Bytes(card.self_sig_pq.clone()),
    ));
    entries.retain(|(k, _)| !matches!(k, Value::Text(s) if s == missing_key));
    encode_map(&entries).expect("card bytes missing a field must still encode")
}

/// The unknown-field branch must carry only the entry's ordinal, never
/// the offending key text — a Contact Card is public by design, but
/// formatting arbitrary peer-supplied text into a diagnostic that
/// reaches a log is its own hazard (#474). Asserts BOTH the typed shape
/// AND that the attacker-controlled key never reaches the rendered
/// message; a shape-only assertion would pass even if the key leaked.
#[test]
fn unknown_card_field_reports_an_index_not_the_key() {
    const ROGUE: &str = "attacker-controlled-\u{1b}[2Kfield";
    let bytes = card_bytes_with_extra_field(ROGUE);

    let err = ContactCard::from_canonical_cbor(&bytes).expect_err("unknown field must be rejected");

    assert!(
        matches!(err, CardError::UnknownField { .. }),
        "expected UnknownField, got {err:?}"
    );
    assert!(
        !format!("{err}").contains("attacker-controlled"),
        "attacker-controlled text reached the message: {err}"
    );
}

/// A required field's absence must name the spec key as a compile-time
/// constant, not a copy of parsed input.
#[test]
fn missing_field_names_the_spec_key_as_a_static_str() {
    let bytes = card_bytes_missing(KEY_CONTACT_UUID);

    let err = ContactCard::from_canonical_cbor(&bytes).expect_err("missing field must be rejected");

    assert!(
        matches!(err, CardError::MissingField { field } if field == KEY_CONTACT_UUID),
        "expected MissingField {{ field: contact_uuid }}, got {err:?}"
    );
}

/// A known §6 field appearing twice must be reported by its spec key
/// name, not the loop-local parsed `String`.
#[test]
fn duplicate_field_names_the_spec_key_as_a_static_str() {
    let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
    let mut entries: Vec<(Value, Value)> = Vec::new();
    card.push_pre_sig_entries(&mut entries);
    entries.push((
        Value::Text(KEY_SELF_SIG_ED.into()),
        Value::Bytes(card.self_sig_ed.to_vec()),
    ));
    entries.push((
        Value::Text(KEY_SELF_SIG_PQ.into()),
        Value::Bytes(card.self_sig_pq.clone()),
    ));
    // Duplicate the display_name entry; the parser's set_once guard
    // must fire on the second occurrence.
    entries.push((
        Value::Text(KEY_DISPLAY_NAME.into()),
        Value::Text("second-copy".into()),
    ));
    // Built with raw `ciborium` rather than `encode_map`: since #602 the
    // card's own encoder REFUSES to emit a duplicate key, which is the
    // point of `card_encode_path_rejects_a_duplicate_key` in
    // `encode/tests.rs`. Hostile bytes are not something a sanctioned
    // encoder should be able to produce, so they are assembled here
    // instead — the same way
    // `core/tests/identity.rs::card_parse_rejects_duplicate_keys` has
    // always built its own. Key order is irrelevant to this test:
    // `from_canonical_cbor` documents that it tolerates non-§6 order.
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut bytes)
        .expect("hostile-peer bytes must encode with a duplicate");

    let err =
        ContactCard::from_canonical_cbor(&bytes).expect_err("duplicate field must be rejected");

    assert!(
        matches!(err, CardError::DuplicateField { field } if field == KEY_DISPLAY_NAME),
        "expected DuplicateField {{ field: display_name }}, got {err:?}"
    );
}
