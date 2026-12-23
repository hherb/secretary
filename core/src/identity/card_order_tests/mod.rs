//! Rust twins of conformance Section RTS check 5, `contact_card` rows (task
//! 10): two-fault card bodies whose reported error depends on
//! [`ContactCard::from_canonical_cbor`]'s phase order.
//!
//! **Parity, not spec.** crypto-design §6 fixes no report order between
//! these eight precedence claims (#618's lesson, restated for the card).
//! These bodies pin the order `from_canonical_cbor` shares with
//! `py_decode_contact_card`: the byte walk, the top-level map, each entry's
//! key type / unknown-key / value check in wire order, the deferred
//! `card_version != 1` comparison, missing required keys, canonical form
//! last. Section RTS's `_card_ordering_cases` pins Python's side; this
//! module pins Rust's, so a reorder on either side reds a test in its own
//! language rather than surfacing only in a local full-corpus replay.
//!
//! **Each test proves its body discriminates.** A two-fault body pins an
//! order only if its faults, each alone, name DIFFERENT errors. Every test
//! therefore asserts a single-fault control beside the two-fault body.
//!
//! **The last four rows (fix round 1) have only ONE control, not two, and
//! that is structural rather than an oversight.** `undefined`,
//! `depth_257`, `float` and `bignum_narrow` were committed single-fault
//! seeds until this round found each also carries a competing,
//! order-dependent verdict — but the card has **no** forward-compat
//! `unknown` bag, so a simple-value / depth / rule-4 fault can only ever be
//! planted inside a KNOWN field's value, where a per-field type check
//! always also applies. There is therefore no way to build a standalone
//! body that reaches the walk's own verdict (`malformed_cbor` or
//! `rule4_tag_or_float`) with nothing else to compete against it — every
//! one of this file's other single-fault `#[test]`s and every committed
//! `malformed_cbor`/`rule4_tag_or_float` seed already IS that attempt, for
//! every shape where it is possible (`two_byte_simple` and
//! `nested_indefinite_chunk` stay committed precisely because, measured
//! directly, each is malformed at the raw parse layer with no competing
//! reading to order against).
//!
//! `bignum_wide` is NOT in that set, and this doc said it was (#698 review).
//! A bignum tag over a definite 9-byte string is well-formed CBOR: both
//! parsers accept it, `ciborium` keeping a `Value::Tag` and `cbor2` folding
//! it to an `int`. It has two competing readings and they DIFFER by
//! language -- with the walk disabled Rust reaches `take_u64` and says
//! `wrong_type`, Python re-encodes and says `non_canonical_unclassified`.
//! It stays committed as a PARITY-ORDER row of the same class `record`'s
//! three `rule4_tag_or_float__*` seeds already are, accepted under #668,
//! not as a row without a competing reading. The sibling doc in
//! `core/tests/rule_token_seeds_helpers/contact_card.rs` scopes the
//! raw-parse-layer claim to two files and is the one that was right.
//!
//! Each of the four rows below therefore asserts the two-fault body against
//! the walk-first verdict, and ONE control demonstrating the competing
//! verdict alone.
//!
//! Bodies are built from the committed `with_sigs.cbor` seed by value
//! surgery, or from minimal hand-built maps; none needs key material of its
//! own — [`ContactCard::from_canonical_cbor`] never verifies a signature.
//!
//! **Both languages read the SAME two-fault bytes (#702).** Each two-fault
//! body has one builder in [`CASES`], and `core/tests/data/card_order_kat.json`
//! holds what those builders produce: Section RTS check 5 replays the file's
//! bytes, and every `#[test]` below decodes the file's bytes too.
//! [`every_kat_row_is_the_body_its_builder_builds`] binds each row to its
//! builder, so a builder edited without regenerating the file reds here, and
//! a row whose `rule` disagrees with this decoder reds here as well. Before
//! #702 each side hand-built its own bodies, so the two could drift apart
//! with both still green. The single-fault CONTROLS stay Rust-only: the
//! file is not a CI-replayed corpus, since §6 fixes no order to replay.
//! Regenerate it with
//! `cargo test --release -p secretary-core --lib -- --ignored generate_card_order_kat`.

mod cases;

use ciborium::Value;

use crate::identity::card::CardError;

use cases::{
    bad_version_entries, decode, encode, kat_body, kat_rows, raw_entries, raw_map, raw_with_value,
    text, with_key_repeated, with_sigs_entries, with_value, without_key, CASES, KAT_PATH,
    KEY_CREATED_AT, KEY_DISPLAY_NAME, KEY_X25519_PK, TRAILING_BYTE, WITH_SIGS,
};

#[test]
fn every_kat_row_is_the_body_its_builder_builds() {
    let rows = kat_rows();
    let labels: Vec<&str> = rows.iter().map(|(l, _, _)| l.as_str()).collect();
    let declared: Vec<&str> = CASES.iter().map(|(l, _)| *l).collect();
    assert_eq!(
        labels, declared,
        "card_order_kat.json's rows are not CASES; regenerate it"
    );
    for ((label, rule, body), (_, build)) in rows.iter().zip(CASES) {
        assert!(
            *body == build(),
            "{label}: the fixture's body is not what its builder builds; regenerate it"
        );
        let err = decode(body).expect_err("every two-fault body is rejected");
        assert_eq!(
            rule,
            err.rule_token().as_str(),
            "{label}: the fixture's rule is not what this decoder reports"
        );
    }
}

#[test]
#[ignore = "regenerates core/tests/data/card_order_kat.json"]
fn generate_card_order_kat() {
    let rows: Vec<serde_json::Value> = CASES
        .iter()
        .map(|(label, build)| {
            let body = build();
            let rule = decode(&body)
                .expect_err("every two-fault body is rejected")
                .rule_token()
                .as_str();
            serde_json::json!({ "label": label, "rule": rule, "body_hex": hex::encode(&body) })
        })
        .collect();
    let kat = serde_json::json!({
        "_comment": "Two-fault contact_card bodies whose verdict depends on decode phase order: PARITY, not spec (crypto-design §6 fixes no report order). Built and read by core/src/identity/card_order_tests/, and read by conformance Section RTS check 5 (#702). Not a corpus: never put these under fuzz/seeds or diff_regressions. Regenerate with `cargo test --release -p secretary-core --lib -- --ignored generate_card_order_kat`.",
        "rows": rows,
    });
    let pretty = serde_json::to_string_pretty(&kat).expect("serialise the fixture");
    std::fs::write(KAT_PATH, format!("{pretty}\n"))
        .unwrap_or_else(|e| panic!("write {KAT_PATH}: {e}"));
}

#[test]
fn a_wrong_type_beside_a_card_version_the_value_check_has_not_run_reports_the_wrong_type() {
    // `card_version` sorts BEFORE `display_name` in canonical key order, so
    // this plants the type fault on a field visited LATER in the entry
    // loop than `card_version`'s own entry — proving the `!= 1` comparison
    // really is deferred to after the WHOLE loop, not merely to after
    // `card_version`'s own entry.
    let wrong_display_name = with_value(
        with_sigs_entries(),
        KEY_DISPLAY_NAME,
        Value::Integer(5.into()),
    );

    assert!(matches!(
        decode(&encode(&Value::Map(wrong_display_name))),
        Err(CardError::Malformed(_))
    ));
    assert!(matches!(
        decode(&encode(&Value::Map(bad_version_entries()))),
        Err(CardError::InvalidVersion)
    ));
    assert!(matches!(
        decode(&kat_body("wrong_type_beside_deferred_card_version")),
        Err(CardError::Malformed(_))
    ));
}

#[test]
fn a_wrong_card_version_beside_a_missing_required_key_reports_the_version() {
    // The OTHER branch of the deferral above: a missing key rather than a
    // wrong-typed one. `parse_card_map` requires and compares
    // `card_version` before it reports any missing field, so the version
    // wins; Python defers its own comparison to the same position, ahead of
    // `first_missing_key_in_sorted_order`. Reverse either side and the pair
    // reads `unsupported_version` against `missing_field` — a live
    // divergence on a strictly compared target, and until #698 the order
    // was implemented in both languages and pinned in neither.
    let missing_only = without_key(with_sigs_entries(), KEY_X25519_PK);

    // Each control demonstrates its own verdict alone ...
    assert!(matches!(
        decode(&encode(&Value::Map(missing_only))),
        Err(CardError::MissingField { .. })
    ));
    assert!(matches!(
        decode(&encode(&Value::Map(bad_version_entries()))),
        Err(CardError::InvalidVersion)
    ));
    // ... and the two-fault body reports the version, not the missing key.
    assert!(matches!(
        decode(&kat_body("bad_card_version_beside_missing_key")),
        Err(CardError::InvalidVersion)
    ));
}

#[test]
fn a_repeated_key_whose_second_copy_is_wrong_typed_reports_the_wrong_type() {
    let both_valid = with_key_repeated(
        with_sigs_entries(),
        KEY_CREATED_AT,
        Value::Integer(0.into()),
    );
    // Fix round 1 (MINOR 5): reuse the same clean, single-fault wrong-type
    // control the next test builds, rather than a one-entry map that ALSO
    // carries nine missing required fields.
    let wrong_type_alone = with_value(with_sigs_entries(), KEY_CREATED_AT, text("bad"));

    assert!(matches!(
        decode(&encode(&Value::Map(both_valid))),
        Err(CardError::DuplicateField {
            field: KEY_CREATED_AT
        })
    ));
    assert!(matches!(
        decode(&encode(&Value::Map(wrong_type_alone))),
        Err(CardError::Malformed(_))
    ));
    assert!(matches!(
        decode(&kat_body("repeated_key_second_copy_wrong_type")),
        Err(CardError::Malformed(_))
    ));
}

#[test]
fn a_wrong_typed_field_beside_trailing_bytes_reports_the_wrong_type() {
    let wrong_created_at = with_value(with_sigs_entries(), KEY_CREATED_AT, text("bad"));
    let wrong_alone = encode(&Value::Map(wrong_created_at));
    let both = kat_body("wrong_type_beside_trailing_bytes");
    let mut trailing_alone = WITH_SIGS.to_vec();
    trailing_alone.push(TRAILING_BYTE);

    assert!(matches!(decode(&wrong_alone), Err(CardError::Malformed(_))));
    assert!(matches!(
        decode(&trailing_alone),
        Err(CardError::NonCanonicalCbor)
    ));
    assert!(matches!(decode(&both), Err(CardError::Malformed(_))));
}

/// Fix round 1 (IMPORTANT 1): moved off the committed corpus. `undefined`
/// (`0xf7`) is well-formed nowhere in this format, so the walk rejects it —
/// but `ciborium` itself parses it to `Value::Null` (measured), which is
/// exactly what a per-field type check alone would then reject as
/// `wrong_type`. See the module doc for why the walk's OWN verdict has no
/// standalone control here.
#[test]
fn an_undefined_created_at_reports_malformed_cbor() {
    let both = kat_body("undefined_created_at");
    // `null` (well-formed; one of the walk's three sanctioned simple
    // values) is still not an integer.
    let wrong_type_alone = encode(&Value::Map(with_value(
        with_sigs_entries(),
        KEY_CREATED_AT,
        Value::Null,
    )));

    assert!(matches!(
        decode(&wrong_type_alone),
        Err(CardError::Malformed(_))
    ));
    assert!(matches!(decode(&both), Err(CardError::CborDecode(_))));
}

/// Fix round 1 (IMPORTANT 1): moved off the committed corpus. 256 nested
/// one-element arrays around `0` sit `created_at` at nesting level 257 —
/// one past crypto-design §6.2 rule 6's limit, which the walk rejects. **This
/// row alone does not prove the walk is what rejects it**: `ciborium` 0.2.2
/// has its own built-in recursion limit, numerically 256, so a 257-level
/// body is rejected by `ciborium`'s own parse whether or not the walk runs
/// first (#695) — measured by disabling the walk's call, which does not red
/// this test. An earlier version of this comment claimed the opposite,
/// that `ciborium` "parses arbitrarily deep arrays fine (measured to at
/// least 257 levels)"; that measurement was never taken and is false.
#[test]
fn an_excessively_deep_created_at_reports_malformed_cbor() {
    let both = kat_body("deep_created_at");
    // An empty array is well within the depth limit and still not an
    // integer.
    let wrong_type_alone = encode(&Value::Map(with_value(
        with_sigs_entries(),
        KEY_CREATED_AT,
        Value::Array(vec![]),
    )));

    assert!(matches!(
        decode(&wrong_type_alone),
        Err(CardError::Malformed(_))
    ));
    assert!(matches!(decode(&both), Err(CardError::CborDecode(_))));
}

/// Fix round 1 (IMPORTANT 1): moved off the committed corpus. A float
/// anywhere in the body is crypto-design §6.2 rule 4, which the walk
/// rejects before interpretation — but `ciborium` parses a float16 fine
/// (`Value::Float`), which a per-field type check alone would then reject
/// as `wrong_type`.
#[test]
fn a_float_created_at_reports_rule_four() {
    let both = kat_body("float_created_at");
    let wrong_type_alone = encode(&Value::Map(with_value(
        with_sigs_entries(),
        KEY_CREATED_AT,
        Value::Null,
    )));

    assert!(matches!(
        decode(&wrong_type_alone),
        Err(CardError::Malformed(_))
    ));
    assert!(matches!(
        decode(&both),
        Err(CardError::FloatRejected { .. })
    ));
}

/// Fix round 1 (IMPORTANT 1): moved off the committed corpus. A bignum tag
/// over a definite byte string of 1 byte is also rule 4, which the walk
/// rejects — but within that width `ciborium` folds it to a plain integer
/// (measured), which passes every type check and is caught only by the
/// final canonical-form re-encode, the same way a non-shortest-form integer
/// is.
#[test]
fn a_narrow_bignum_created_at_reports_rule_four() {
    let both = kat_body("narrow_bignum_created_at");
    // Non-shortest form: still parses to the plain integer 5, passing every
    // type check, and caught only by the final re-encode comparison.
    // `ciborium::Value`'s serializer always emits shortest form, so this
    // needs a raw splice rather than a `Value` literal.
    let non_canonical_alone = raw_map(&raw_with_value(
        &raw_entries(WITH_SIGS),
        KEY_CREATED_AT,
        vec![0x18, 0x05],
    ));

    assert!(matches!(
        decode(&non_canonical_alone),
        Err(CardError::NonCanonicalCbor)
    ));
    assert!(matches!(decode(&both), Err(CardError::TagRejected)));
}

/// Every `#[test]` above that twins a Section RTS check 5 `contact_card`
/// row (#705). [`CASES`] binds the BODIES; this binds the tests that assert
/// each body's controls, which deleting a test left unbound. Deleting a twin
/// is a compile error until its row goes too, and then
/// [`every_python_ordering_row_has_its_rust_twin`] reds against the count
/// the Python builder is held to. The census also RUNS every twin, so a
/// removed `#[test]` or an added `#[ignore]` cannot leave one unrun.
const ORDER_TWINS: &[fn()] = &[
    a_wrong_type_beside_a_card_version_the_value_check_has_not_run_reports_the_wrong_type,
    a_wrong_card_version_beside_a_missing_required_key_reports_the_version,
    a_repeated_key_whose_second_copy_is_wrong_typed_reports_the_wrong_type,
    a_wrong_typed_field_beside_trailing_bytes_reports_the_wrong_type,
    an_undefined_created_at_reports_malformed_cbor,
    an_excessively_deep_created_at_reports_malformed_cbor,
    a_float_created_at_reports_rule_four,
    a_narrow_bignum_created_at_reports_rule_four,
];

#[test]
fn every_python_ordering_row_has_its_rust_twin() {
    ORDER_TWINS.iter().for_each(|twin| twin());
    assert_eq!(
        ORDER_TWINS.len(),
        crate::vault::ordering_case_counts::ordering_case_count("contact_card"),
        "ordering_case_counts.json's contact_card count is not this module's twin count"
    );
}
