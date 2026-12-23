//! Negative paths: version, shape, float, missing-field and duplicate-key
//! rejections, including #589's duplicate-outranks-malformed ordering.

use super::*;

// ---- Negative paths --------------------------------------------------
//
// Every test below drives `decode_manifest`; several build their input
// through `encode` or `crate::vault::canonical::encode_canonical_map`.

#[test]
fn rejects_unsupported_manifest_version() {
    let bytes = build_manifest_map_with_overrides(Some(2), true);
    let err = decode_manifest(&bytes).expect_err("manifest_version=2 must reject");
    assert!(
        matches!(err, ManifestError::UnsupportedManifestVersion(2)),
        "expected UnsupportedManifestVersion(2), got {err:?}"
    );
}

#[test]
fn rejects_non_map_top_level() {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Array(Vec::new()), &mut buf).expect("encode array");
    let err = decode_manifest(&buf).expect_err("array top-level must reject");
    assert!(
        matches!(err, ManifestError::NotAMap),
        "expected NotAMap, got {err:?}"
    );
}

#[test]
fn rejects_float_in_unknown_value() {
    // Build a manifest map with an unknown top-level key whose value
    // is a CBOR float. The float-rejection walker fires up front in
    // decode_manifest before the unknown bag is even populated.
    let entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_MANIFEST_VERSION.into()),
            Value::Integer(u64::from(MANIFEST_VERSION_V1).into()),
        ),
        (
            Value::Text(KEY_VAULT_UUID.into()),
            Value::Bytes([0x01; UUID_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_FORMAT_VERSION.into()),
            Value::Integer(u64::from(FORMAT_VERSION_V1).into()),
        ),
        (
            Value::Text(KEY_SUITE_ID.into()),
            Value::Integer(u64::from(SUITE_ID_V1).into()),
        ),
        (
            Value::Text(KEY_OWNER_USER_UUID.into()),
            Value::Bytes([0x02; UUID_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_VECTOR_CLOCK.into()),
            Value::Array(Vec::new()),
        ),
        (Value::Text(KEY_BLOCKS.into()), Value::Array(Vec::new())),
        (Value::Text(KEY_TRASH.into()), Value::Array(Vec::new())),
        (Value::Text(KEY_KDF_PARAMS.into()), dummy_kdf_params_value()),
        // Float lives inside an unknown forward-compat key.
        (Value::Text("future_floaty".into()), Value::Float(1.5)),
    ];
    let bytes = encode_canonical_map(&entries).expect("encode_canonical_map");

    let err = decode_manifest(&bytes).expect_err("float must be rejected");
    assert!(
        matches!(
            err,
            ManifestError::Canonical(CanonicalError::FloatRejected { .. })
        ),
        "expected Canonical(FloatRejected), got {err:?}"
    );
}

#[test]
fn rejects_missing_required_field_vault_uuid() {
    let bytes = build_manifest_map_with_overrides(Some(MANIFEST_VERSION_V1), false);
    let err = decode_manifest(&bytes).expect_err("missing vault_uuid must reject");
    assert!(
        matches!(
            err,
            ManifestError::MissingField {
                field: KEY_VAULT_UUID
            }
        ),
        "expected MissingField {{ field: \"vault_uuid\" }}, got {err:?}"
    );
}

/// `parse_manifest_map` is the last of four decoders without a
/// duplicate-key check; the other three reject and this one silently
/// last-wins (#568). Defence in depth, not a live hole: the manifest
/// body is covered by the hybrid signature (Ed25519 AND ML-DSA-65),
/// computed over the on-disk AEAD ciphertext — an attacker without the
/// owner's signing keys cannot forge a duplicate-key manifest that
/// still verifies. When #568 landed, `decode_manifest` — unlike
/// `block::decode_plaintext` / `record::decode` — had no independent
/// re-encode-and-compare canonicality backstop of its own, so the
/// signature was the *only* defence a duplicate key ran into, not a
/// second layer over an existing one. #572 has since added that
/// backstop; #568's justification is unaffected, because a duplicate
/// top-level key must still produce the precise `DuplicateKey` rather
/// than the generic `NonCanonicalEncoding` — which the sweep below now
/// also pins, for all nine keys.
#[test]
fn a_manifest_with_a_repeated_key_is_rejected() {
    let m = populated_manifest();
    let bytes = encode_manifest(&m).expect("encode");

    let entries = match ciborium::de::from_reader::<Value, _>(bytes.expose()).expect("parse") {
        Value::Map(m) => m,
        other => panic!("expected a map, got {other:?}"),
    };

    // EVERY known key, not just whichever sorts first. The check is
    // per-SLOT — nine independent `Once` slots rather than the single
    // shared `BTreeSet` lookup the first version used — so a test that
    // duplicates only `entries[0]` pins exactly one of the nine and
    // leaves eight deletable with the suite green. That is the "nothing
    // would notice if it were removed" failure this whole sweep exists
    // to close (#575 review).
    //
    // Since #589 the nine arms share ONE implementation (`Once::set`), so
    // a per-arm mutation OF THE DUPLICATE CHECK ITSELF is no longer
    // expressible — there is one guard, not nine, and deleting it reds
    // every sweep at once. Say it that narrowly: a per-arm mutation of the
    // `KEY_*` ARGUMENT very much is expressible (one arm passing the wrong
    // constant compiles cleanly), which is precisely what this sweep still
    // catches and what a shared implementation cannot enforce. An earlier
    // draft of this comment said "a per-arm mutation is no longer
    // expressible" flatly, and the mutation run that checked the very next
    // clause disproved it.
    //
    // The rejection itself is mutation-verified in `slot::tests`. The
    // `require` side of the same argument is swept by
    // `a_manifest_missing_any_required_key_names_that_key` below.
    assert_eq!(
        entries.len(),
        9,
        "populated_manifest() is expected to emit all nine known keys and \
         no unknowns; the sweep below covers whatever it emits, but a \
         change here means the arm census moved"
    );

    for i in 0..entries.len() {
        let repeated = match &entries[i].0 {
            Value::Text(s) => s.clone(),
            other => panic!("non-text manifest key: {other:?}"),
        };

        // Re-parse, duplicate entry `i`, re-encode. Non-canonical by
        // construction, and since #572 `decode_manifest` DOES have a
        // re-encode-and-compare check that would reject it — so this
        // loop is now also an ordering assertion at the TOP level, the
        // sibling of `duplicate_key_wins_over_non_canonical_encoding`'s
        // nested one: the precise `DuplicateKey` must be the thing that
        // fires, not the generic `NonCanonicalEncoding` and not some
        // other decode failure downstream.
        let mut doubled_entries = entries.clone();
        doubled_entries.push(entries[i].clone());
        let mut doubled = Vec::new();
        ciborium::ser::into_writer(&Value::Map(doubled_entries), &mut doubled).expect("re-encode");

        let err = decode_manifest(&doubled).expect_err("a repeated key must be rejected");
        match err {
            ManifestError::DuplicateKey { field, .. } => assert_eq!(
                field, repeated,
                "DuplicateKey must name the key that was actually repeated"
            ),
            other => panic!("expected DuplicateKey for {repeated}, got {other:?}"),
        }
    }
}

/// The unknown-key arm has its own duplicate check — `UnknownBag::insert`,
/// over `BTreeMap::insert`'s previous-value return, rather than a `Once`
/// slot — so it needs its own test (#575 review). `field` is the literal `"<unknown>"`: the
/// repeated key here is attacker-influenced forward-compat text from
/// inside the encrypted manifest, and carrying it would be exactly the
/// #474 leak class.
#[test]
fn a_manifest_with_a_repeated_unknown_key_is_rejected() {
    let mut m = populated_manifest();
    m.unknown.insert(
        "future_field".to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("UnknownValue"),
    );
    let bytes = encode_manifest(&m).expect("encode");

    let mut entries = match ciborium::de::from_reader::<Value, _>(bytes.expose()).expect("parse") {
        Value::Map(m) => m,
        other => panic!("expected a map, got {other:?}"),
    };
    let unknown_entry = entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == "future_field"))
        .expect("the unknown key must be on the wire")
        .clone();
    entries.push(unknown_entry);
    let mut doubled = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut doubled).expect("re-encode");

    let err = decode_manifest(&doubled).expect_err("a repeated unknown key must be rejected");
    assert!(
        matches!(
            err,
            ManifestError::DuplicateKey {
                field: "<unknown>",
                index: _
            }
        ),
        "expected DuplicateKey {{ field: \"<unknown>\" }}, got {err:?}"
    );
}

/// Regression: ensures `decode_manifest` surfaces a typed `CborDecode`
/// error (with a classified [`CborFault`] payload, #474) when `ciborium`
/// itself can't parse the input bytes. Pins that the
/// `ciborium::de::Error → ManifestError` adaptation at the top of
/// `decode_manifest` is wired correctly — without this, a parse error
/// inside the manifest layer could collapse into a panic or a different
/// error variant on a future refactor.
#[test]
fn rejects_cbor_garbage() {
    // 16 bytes of 0xff — not a valid CBOR head byte for any major
    // type that decodes to a complete value (0xff is the indefinite-
    // length break, illegal at the top level).
    let bytes = [0xffu8; 16];
    let err = decode_manifest(&bytes).expect_err("garbage bytes must fail to parse");
    // CborDecode carries a data-free CborFault (not the upstream ciborium
    // message, #474), so a wildcard match is still the right granularity
    // here — this test pins the variant, not the classification.
    assert!(
        matches!(err, ManifestError::CborDecode(_)),
        "expected CborDecode(_), got {err:?}"
    );
}

/// The top-level map has the same ordering property the four nested
/// parsers do: a duplicate key is reported even when the second copy is
/// MALFORMED, because the vacancy check precedes the fill.
///
/// The nested half of this property lives in
/// [`entries::tests::duplicate_keys::a_duplicate_key_outranks_a_malformed_second_copy`](super::super::entries);
/// both exist because #589 replaced 31 hand-copied `is_some()` guards with
/// [`slot::Once`](super::super::slot), whose `set` takes a CLOSURE precisely so
/// the fill cannot run on an occupied slot. An eager parameter would flip
/// this rejection to `WrongType` — a real behaviour change to a v1-frozen
/// decoder that no pre-#589 test could see, since every duplicate fixture
/// in the tree repeats a well-typed pair.
#[test]
fn top_level_duplicate_key_outranks_a_malformed_second_copy() {
    let bytes = encode_manifest(&minimal_manifest()).expect("encode");
    let mut entries = parse_to_value_map(bytes.expose());
    let repeat_index = entries.len();
    // A text string where §4.2 requires a 16-byte string: reaching the
    // fill at all would yield `WrongType`.
    entries.push((
        Value::Text(KEY_VAULT_UUID.into()),
        Value::Text("not a uuid".into()),
    ));

    match parse_manifest_map(&entries) {
        Err(ManifestError::DuplicateKey { field, index }) => {
            assert_eq!(field, KEY_VAULT_UUID, "must name the repeated key");
            assert_eq!(index, repeat_index, "must report the ordinal of the repeat");
        }
        other => panic!(
            "a duplicate key must outrank the malformed second copy, got {}",
            unexpected(&other)
        ),
    }
}

/// The top-level half of `entries::tests::missing_keys::
/// every_nested_parser_names_the_required_key_it_is_missing`: each of the
/// nine §4.2-required top-level keys, dropped one at a time, must be named
/// by the resulting [`ManifestError::MissingField`].
///
/// Nine here plus seventeen there is all 26 `Once::require` sites. Before
/// these two, `rejects_missing_required_field_vault_uuid` above was the ONLY
/// assertion on a manifest missing-field name in the tree — one of 26 — while
/// the `Once::set` side was swept at all 28 arms. #589 made both sides one
/// shared implementation, so the same argument the duplicate sweep records
/// (once the arms share an implementation the `KEY_*` constant is the only
/// per-arm thing left) applies to `require` and had no counterpart.
///
/// Dropping a key from a canonically-encoded map leaves the remainder sorted
/// and canonical, so the §4.3 step-4 re-encode is not what fires here — and
/// it could not be, since `parse_manifest_map` returns first. The precise
/// `MissingField` is the thing under test, exactly as `DuplicateKey` is in
/// the sweep above.
#[test]
fn a_manifest_missing_any_required_key_names_that_key() {
    let bytes = encode_manifest(&populated_manifest()).expect("encode");
    let entries = parse_to_value_map(bytes.expose());

    assert_eq!(
        entries.len(),
        9,
        "populated_manifest() is expected to emit all nine known keys and no \
         unknowns; a change here means the arm census moved"
    );

    for i in 0..entries.len() {
        let dropped = match &entries[i].0 {
            Value::Text(s) => s.clone(),
            other => panic!("non-text manifest key: {other:?}"),
        };

        let mut without = entries.clone();
        without.remove(i);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&Value::Map(without), &mut buf).expect("re-encode");

        match decode_manifest(&buf) {
            Err(ManifestError::MissingField { field }) => assert_eq!(
                field, dropped,
                "MissingField must name the required key that was dropped"
            ),
            other => panic!(
                "dropping {dropped} must report MissingField, got {}",
                unexpected(&other)
            ),
        }
    }
}
