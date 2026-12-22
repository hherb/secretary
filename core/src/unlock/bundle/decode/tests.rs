//! `from_canonical_cbor` rejection tests. The wipe-count tests are in
//! `tests/hygiene.rs`.

use super::*;
use crate::unlock::bundle::{generate, BUNDLE_ML_DSA_65_SK_LEN};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

mod hygiene;

// #518: pre-fix, the `.ok_or(BundleError::MissingField(_))?` chain in the
// struct construction returned BEFORE the explicit wipe block that then
// followed it, leaving whichever secret keys were already decoded on the
// stack. `Option<[u8; N]>` is `Copy`, so struct construction copied rather
// than moved them out.
//
// As in mnemonic.rs, this pins the path and its error variant, not the
// wipe itself — a dead stack frame is not observable from safe Rust
// (spec §5.4). Do not read a passing error-variant match here as
// evidence the memory was zeroed. No pre-existing test in the bundle
// module or in `core/tests/` covered `MissingField` before this one
// (checked at #518, when the module was the single file `bundle.rs`;
// the equivalent today is
// `grep -rn MissingField core/tests/ core/src/unlock/bundle/`).
#[test]
fn from_canonical_cbor_reports_the_missing_field_and_takes_the_early_return() {
    // Build a valid, full-shape bundle, then drop `ed25519_sk` from its
    // encoded map. `x25519_sk` (sorted earlier under canonical CBOR key
    // order) is still present and gets decoded successfully into the
    // now-`Sensitive`-wrapped `x25519_sk_bytes` local before the loop
    // finishes; the missing `ed25519_sk` then makes the struct
    // construction's `ed25519_sk_bytes.ok_or(MissingField(..))?` return
    // early. Pre-fix, that early return skipped the explicit wipe block
    // entirely, leaving the already-decoded `x25519_sk_bytes` Copy-typed
    // stack slot behind — exactly the path this test pins.
    let err = IdentityBundle::from_canonical_cbor(&bundle_bytes_without(KEY_ED25519_SK))
        .expect_err("ed25519_sk is a required field");
    assert!(
        matches!(err, BundleError::MissingField(s) if s == KEY_ED25519_SK),
        "expected MissingField(\"ed25519_sk\"), got {err:?}"
    );
}

// The `Vec`-typed sibling of the test above, and the reason the two are
// separate. Dropping `x25519_pk` returns at the SECOND field of the
// struct literal, so BOTH `ml_kem_768_sk_bytes` and `ml_dsa_65_sk_bytes`
// are still `Some(..)` and still unmoved when the `?` fires — the ML-KEM
// key is not reachable in that state by removing `ed25519_sk`, because
// by then it has already been moved into the struct.
//
// Those two slots were `Option<Vec<u8>>` until this fix, so the early
// return freed a 2400-byte ML-KEM-768 decapsulation key and an ML-DSA-65
// secret key to the allocator without zeroizing. The idiom census could
// not see them: it greps for `.zeroize()` calls, and these never had one.
//
// Same disclaimer as above — this pins that the path is reached and
// keeps its error variant. It does NOT observe the wipe.
#[test]
// Named for what it ASSERTS, not for the memory property it sits beside.
// The previous name — `..._leaves_both_pq_secret_keys_wrapped` — promised
// a wrappedness check the body does not make (and could not: wrappedness
// is not observable from safe Rust). The two PQ keys being `Sensitive` is
// enforced by their declared types, not here.
fn from_canonical_cbor_reports_the_missing_pk_before_reading_the_pq_keys() {
    let err = IdentityBundle::from_canonical_cbor(&bundle_bytes_without(KEY_X25519_PK))
        .expect_err("x25519_pk is a required field");
    assert!(
        matches!(err, BundleError::MissingField(s) if s == KEY_X25519_PK),
        "expected MissingField(\"x25519_pk\"), got {err:?}"
    );
}

/// Encode a valid full-shape bundle, then drop exactly one key from its
/// CBOR map. Removing one entry from an already-canonically-sorted map
/// leaves the remainder sorted, so no re-sort is needed before
/// re-encoding.
fn bundle_bytes_without(omit: &str) -> Vec<u8> {
    let mut rng = ChaCha20Rng::from_seed([44u8; 32]);
    let b = generate("Carol", 1_714_060_800_002, &mut rng);
    let bytes = b.to_canonical_cbor().expect("encode");

    let value: Value = ciborium::de::from_reader(bytes.expose()).expect("re-decode as CBOR");
    let Value::Map(entries) = value else {
        panic!("expected top-level map")
    };
    let before = entries.len();
    let truncated: Vec<(Value, Value)> = entries
        .into_iter()
        .filter(|(k, _)| !matches!(k, Value::Text(s) if s == omit))
        .collect();
    // Non-vacuity: without this, a typo'd or renamed `omit` would remove
    // nothing, the bundle would decode cleanly, and the caller's
    // `expect_err` would fail with a confusing message far from the
    // cause. Derived from `before` rather than hardcoded so adding a
    // bundle field doesn't turn this into a false failure.
    assert_eq!(
        truncated.len(),
        before - 1,
        "expected exactly one key ({omit}) to be removed from the {before}-field bundle"
    );
    let mut truncated_bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(truncated), &mut truncated_bytes).expect("re-encode");
    truncated_bytes
}

/// Build a minimal, canonical-shaped CBOR bundle map containing exactly
/// the required `user_uuid` field plus an out-of-spec key `extra_key`.
/// Shared by both unknown-field tests below: the fixture shape is
/// identical, only the offending key text differs, which is exactly the
/// axis `unknown_bundle_field_reports_an_index_not_the_key` (#474)
/// exercises.
fn bundle_bytes_with_extra_field(extra_key: &str) -> Vec<u8> {
    let mut entries = vec![
        (
            Value::Text(KEY_USER_UUID.into()),
            Value::Bytes(vec![0u8; 16]),
        ),
        (Value::Text(extra_key.into()), Value::Text("payload".into())),
    ];
    entries.sort_by(|a, b| crate::unlock::bundle::encode::canonical_key_cmp(&a.0, &b.0));
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
    buf
}

#[test]
fn parse_rejects_unknown_field() {
    // Contains a key the spec doesn't define. The decoder must reject
    // before the missing-field check has a chance to fire. `"rogue"`
    // (5 bytes) sorts before `"user_uuid"` (9 bytes) under canonical
    // CBOR key order, so the offending entry is index 0 — stronger than
    // the pre-#474 assertion (which matched the key text itself) since
    // it pins the reported ordinal to the fixture's actual layout rather
    // than merely checking the variant shape.
    let bytes = bundle_bytes_with_extra_field("rogue");
    let err = IdentityBundle::from_canonical_cbor(&bytes).unwrap_err();
    assert!(
        matches!(err, BundleError::UnknownField { index: 0 }),
        "unexpected error: {err:?}"
    );
}

/// `decode.rs`'s unknown-field arm carries an arbitrary map key from the
/// DECRYPTED identity bundle. It must become an ordinal (#474).
#[test]
fn unknown_bundle_field_reports_an_index_not_the_key() {
    const ROGUE: &str = "rogue-secret-looking-key";
    // Reuse the shared fixture builder from `parse_rejects_unknown_field`.
    let bytes = bundle_bytes_with_extra_field(ROGUE);

    let err =
        IdentityBundle::from_canonical_cbor(&bytes).expect_err("unknown field must be rejected");

    assert!(
        matches!(err, BundleError::UnknownField { .. }),
        "expected UnknownField, got {err:?}"
    );
    assert!(
        !format!("{err}").contains(ROGUE),
        "the decrypted bundle key leaked into the message: {err}"
    );
}

#[test]
fn parse_rejects_duplicate_field() {
    // Two identical text keys. ciborium accepts duplicates on encode (it
    // does not police map invariants for `Value::Map`); our decoder must
    // reject them.
    let entries = vec![
        (
            Value::Text(KEY_DISPLAY_NAME.into()),
            Value::Text("Alice".into()),
        ),
        (
            Value::Text(KEY_DISPLAY_NAME.into()),
            Value::Text("Bob".into()),
        ),
    ];
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
    let err = IdentityBundle::from_canonical_cbor(&buf).unwrap_err();
    assert!(
        matches!(err, BundleError::DuplicateField(s) if s == "display_name"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn parse_rejects_a_wrong_size_on_every_rewritten_extraction_site() {
    // #522 hand-rewrote six extraction sites; end-to-end coverage existed
    // for exactly one (`x25519_pk`, below). That matters more than usual
    // here because the length constants collide:
    //
    //     X25519_PK_LEN == ED25519_PK_LEN == 32
    //     X25519_SK_LEN == ED25519_SK_LEN == 32
    //
    // so a copy-paste slip between sibling sites — the new inline
    // `{ let mut pk = ...; take_fixed_bytes_into(v, KEY_X25519_PK, ..) }`
    // block retaining the wrong KEY_ constant, say — is invisible to a
    // round-trip test AND to a length check. Asserting that the reported
    // `field` is the key we actually corrupted is what pins it.
    let sites: &[(&str, usize)] = &[
        (KEY_X25519_SK, X25519_SK_LEN),
        (KEY_X25519_PK, X25519_PK_LEN),
        (KEY_ED25519_SK, ED25519_SK_LEN),
        (KEY_ED25519_PK, ED25519_PK_LEN),
        (KEY_ML_KEM_768_SK, ML_KEM_768_SK_LEN),
        (KEY_ML_DSA_65_SK, BUNDLE_ML_DSA_65_SK_LEN),
    ];

    let mut rng = ChaCha20Rng::from_seed([21u8; 32]);
    let b = generate("Y", 0, &mut rng);
    let canonical = b.to_canonical_cbor().unwrap();

    for (key, expected) in sites {
        let value: Value = ciborium::de::from_reader(canonical.expose()).unwrap();
        let Value::Map(mut entries) = value else {
            panic!("bundle is a map")
        };
        let mut corrupted = false;
        for (k, v) in entries.iter_mut() {
            if matches!(k, Value::Text(s) if s == key) {
                *v = Value::Bytes(vec![0u8; expected + 1]);
                corrupted = true;
            }
        }
        assert!(corrupted, "{key} not present in the encoded bundle");

        let mut buf = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
        let err = IdentityBundle::from_canonical_cbor(&buf)
            .expect_err("an over-long {key} must be rejected");
        match err {
            BundleError::WrongKeySize {
                field,
                expected: e,
                got,
            } => {
                assert_eq!(field, *key, "wrong field reported for {key}");
                assert_eq!(e, *expected, "wrong expected length for {key}");
                assert_eq!(got, expected + 1, "wrong got length for {key}");
            }
            other => panic!("expected WrongKeySize for {key}, got {other:?}"),
        }
    }
}

#[test]
fn a_non_byte_string_value_names_its_field_on_every_byte_string_site() {
    // #552: these sites used to report `Malformed("expected byte string")`
    // with no field. Every one of the eight is swept, for the reason the
    // wrong-size sweep above gives: a sibling site carrying the wrong KEY_
    // constant is invisible unless the reported field is asserted.
    let sites = [
        KEY_X25519_SK,
        KEY_X25519_PK,
        KEY_ML_KEM_768_SK,
        KEY_ML_KEM_768_PK,
        KEY_ED25519_SK,
        KEY_ED25519_PK,
        KEY_ML_DSA_65_SK,
        KEY_ML_DSA_65_PK,
    ];

    let mut rng = ChaCha20Rng::from_seed([22u8; 32]);
    let b = generate("Z", 0, &mut rng);
    let canonical = b.to_canonical_cbor().unwrap();

    for key in sites {
        let value: Value = ciborium::de::from_reader(canonical.expose()).unwrap();
        let Value::Map(mut entries) = value else {
            panic!("bundle is a map")
        };
        let mut corrupted = false;
        for (k, v) in entries.iter_mut() {
            if matches!(k, Value::Text(s) if s == key) {
                *v = Value::Text("not bytes".into());
                corrupted = true;
            }
        }
        assert!(corrupted, "{key} not present in the encoded bundle");

        let mut buf = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
        let err = IdentityBundle::from_canonical_cbor(&buf)
            .expect_err("a text value under {key} must be rejected");
        match err {
            BundleError::WrongValueType { field, expected } => {
                assert_eq!(field, key, "wrong field reported for {key}");
                assert_eq!(expected, "byte string");
            }
            other => panic!("expected WrongValueType for {key}, got {other:?}"),
        }
    }
}

#[test]
fn parse_rejects_wrong_x25519_pk_size() {
    // Build a full-shape valid bundle, then mutate `x25519_pk` to 30
    // bytes. Re-encoding (without the canonical-key sort) is fine here
    // because the original bundle was canonical and we are not changing
    // any keys.
    let mut rng = ChaCha20Rng::from_seed([8u8; 32]);
    let b = generate("X", 0, &mut rng);
    let bytes = b.to_canonical_cbor().unwrap();
    let value: Value = ciborium::de::from_reader(bytes.expose()).unwrap();
    let Value::Map(mut entries) = value else {
        panic!()
    };
    for (k, v) in entries.iter_mut() {
        if let Value::Text(s) = k {
            if s == KEY_X25519_PK {
                *v = Value::Bytes(vec![0u8; 30]);
            }
        }
    }
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
    let err = IdentityBundle::from_canonical_cbor(&buf).unwrap_err();
    assert!(
        matches!(
            err,
            BundleError::WrongKeySize {
                field: "x25519_pk",
                expected: 32,
                got: 30,
            }
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn parse_distinguishes_created_at_type_mismatch_from_range() {
    // A `created_at` set to a text string must report a structural
    // Malformed literal ("expected unsigned integer"), not the
    // misleading `InvalidTimestamp` (which is reserved for "is an
    // integer but doesn't fit u64").
    let mut rng = ChaCha20Rng::from_seed([10u8; 32]);
    let b = generate("X", 0, &mut rng);
    let bytes = b.to_canonical_cbor().unwrap();
    let value: Value = ciborium::de::from_reader(bytes.expose()).unwrap();
    let Value::Map(mut entries) = value else {
        panic!()
    };
    for (k, v) in entries.iter_mut() {
        if let Value::Text(s) = k {
            if s == KEY_CREATED_AT {
                *v = Value::Text("not a timestamp".into());
            }
        }
    }
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
    let err = IdentityBundle::from_canonical_cbor(&buf).unwrap_err();
    assert!(
        matches!(err, BundleError::Malformed("expected unsigned integer")),
        "expected Malformed(\"expected unsigned integer\") for non-integer created_at, got: {err:?}"
    );
}

#[test]
fn parse_rejects_non_canonical_key_order() {
    // Emit fields in §5 listing order (which is NOT canonical: e.g.
    // "user_uuid" sorts after "ml_*" because of length). The decoder
    // must catch this via re-encode-and-compare.
    let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
    let b = generate("X", 0, &mut rng);
    let entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_USER_UUID.into()),
            Value::Bytes(b.user_uuid.to_vec()),
        ),
        (
            Value::Text(KEY_DISPLAY_NAME.into()),
            Value::Text(b.display_name.clone()),
        ),
        (
            Value::Text(KEY_X25519_SK.into()),
            Value::Bytes(b.x25519_sk.expose().to_vec()),
        ),
        (
            Value::Text(KEY_X25519_PK.into()),
            Value::Bytes(b.x25519_pk.to_vec()),
        ),
        (
            Value::Text(KEY_ML_KEM_768_SK.into()),
            Value::Bytes(b.ml_kem_768_sk.expose().clone()),
        ),
        (
            Value::Text(KEY_ML_KEM_768_PK.into()),
            Value::Bytes(b.ml_kem_768_pk.clone()),
        ),
        (
            Value::Text(KEY_ED25519_SK.into()),
            Value::Bytes(b.ed25519_sk.expose().to_vec()),
        ),
        (
            Value::Text(KEY_ED25519_PK.into()),
            Value::Bytes(b.ed25519_pk.to_vec()),
        ),
        (
            Value::Text(KEY_ML_DSA_65_SK.into()),
            Value::Bytes(b.ml_dsa_65_sk.expose().clone()),
        ),
        (
            Value::Text(KEY_ML_DSA_65_PK.into()),
            Value::Bytes(b.ml_dsa_65_pk.clone()),
        ),
        (
            Value::Text(KEY_CREATED_AT.into()),
            Value::Integer(b.created_at_ms.into()),
        ),
    ];
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
    let err = IdentityBundle::from_canonical_cbor(&buf).unwrap_err();
    assert!(
        matches!(err, BundleError::NonCanonicalCbor),
        "unexpected error: {err:?}"
    );
}

/// End-to-end: a bundle whose CBOR carries a repeated key is rejected.
#[test]
fn a_bundle_with_a_repeated_key_is_rejected() {
    let mut rng = ChaCha20Rng::from_seed([62u8; 32]);
    let bundle = generate("dup-test", 1_700_000_000_000, &mut rng);
    let encoded = bundle.to_canonical_cbor().expect("encode");

    // Parse, duplicate the first entry, re-encode. Non-canonical by
    // construction, which is fine: `set_once` must reject it BEFORE
    // the canonicality comparison, so the error must be
    // `DuplicateField`.
    let Value::Map(mut entries) =
        ciborium::de::from_reader::<Value, _>(encoded.expose()).expect("parse")
    else {
        panic!("bundle CBOR must be a map");
    };
    entries.push(entries[0].clone());
    let mut doubled = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut doubled).expect("re-encode");

    let err =
        IdentityBundle::from_canonical_cbor(&doubled).expect_err("a repeated key must be rejected");
    assert!(
        matches!(err, BundleError::DuplicateField(_)),
        "expected DuplicateField, got {err:?}"
    );
}
