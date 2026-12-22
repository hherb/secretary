//! `take_*` extractor and `set_once` tests.

use super::*;
use crate::unlock::bundle::KEY_DISPLAY_NAME;

// --- take_fixed_bytes_into (#522, audit C-4) ----------------------------

#[test]
fn take_fixed_bytes_into_writes_through_on_the_happy_path() {
    let mut out = [0u8; 4];
    take_fixed_bytes_into(Value::Bytes(vec![1, 2, 3, 4]), "field", &mut out)
        .expect("exact length must be accepted");
    assert_eq!(out, [1, 2, 3, 4]);
}

#[test]
fn take_fixed_bytes_into_rejects_a_wrong_length_and_reports_both_sizes() {
    let mut out = [0u8; 4];
    let err = take_fixed_bytes_into(Value::Bytes(vec![1, 2, 3]), "x25519_sk", &mut out)
        .expect_err("short input must be rejected");
    match err {
        BundleError::WrongKeySize {
            field,
            expected,
            got,
        } => {
            assert_eq!(field, "x25519_sk");
            assert_eq!(expected, 4);
            assert_eq!(got, 3);
        }
        other => panic!("expected WrongKeySize, got {other:?}"),
    }
}

#[test]
fn take_fixed_bytes_into_leaves_the_destination_untouched_on_a_wrong_length() {
    // The destination is caller-owned and, at every production call site,
    // already wrapper-covered by `Sensitive::try_build`. A rejected decode
    // must not half-fill it. Seeded non-zero so "untouched" is
    // distinguishable from "zeroed", which a zero-seeded assertion could
    // not tell apart (a #513 review finding).
    let mut out = [0xAAu8; 4];
    let _ = take_fixed_bytes_into(Value::Bytes(vec![1, 2, 3]), "field", &mut out);
    assert_eq!(out, [0xAAu8; 4]);
}

#[test]
fn take_fixed_bytes_into_rejects_a_too_long_input() {
    // The short case alone leaves `got > N` untested, and the two are not
    // symmetric in consequence: if `if got != N` ever regressed to
    // `if got < N`, an over-long CBOR byte string would reach
    // `copy_from_slice` and PANIC on the length mismatch. That input is
    // attacker-controlled (a tampered `identity.bundle.enc`), so the
    // regression would be a decode-path DoS, not a cosmetic slip.
    let mut out = [0xAAu8; 4];
    let err = take_fixed_bytes_into(Value::Bytes(vec![1, 2, 3, 4, 5]), "x25519_sk", &mut out)
        .expect_err("over-long input must be rejected, not truncated");
    assert!(matches!(
        err,
        BundleError::WrongKeySize {
            field: "x25519_sk",
            expected: 4,
            got: 5,
        }
    ));
    assert_eq!(out, [0xAAu8; 4], "rejected decode must not touch the slot");
}

#[test]
fn take_fixed_bytes_into_rejects_an_empty_input() {
    let mut out = [0xAAu8; 4];
    let err = take_fixed_bytes_into(Value::Bytes(Vec::new()), "field", &mut out)
        .expect_err("empty input is not 4 bytes");
    assert!(matches!(err, BundleError::WrongKeySize { got: 0, .. }));
    assert_eq!(out, [0xAAu8; 4]);
}

// --- take_sized_secret / take_sized_public (#522) -----------------------

#[test]
fn take_sized_secret_accepts_the_exact_length_and_keeps_it_wrapped() {
    let got = take_sized_secret(Value::Bytes(vec![7u8; 5]), "ml_kem_768_sk", 5)
        .expect("exact length must be accepted");
    assert_eq!(got.expose().as_slice(), &[7u8; 5]);
}

#[test]
fn take_sized_secret_rejects_a_wrong_length_and_reports_both_sizes() {
    // This arm had no test at all: `take_sized_bytes` covered the two
    // largest secrets in the bundle (the 2400-byte ML-KEM-768 key and the
    // ML-DSA-65 seed) and only its `take_fixed_bytes_into` sibling was
    // exercised.
    let err = take_sized_secret(Value::Bytes(vec![0u8; 3]), "ml_dsa_65_sk", 32)
        .expect_err("short input must be rejected");
    assert!(matches!(
        err,
        BundleError::WrongKeySize {
            field: "ml_dsa_65_sk",
            expected: 32,
            got: 3,
        }
    ));
}

#[test]
fn take_sized_secret_rejects_a_non_bytes_cbor_value() {
    let err = take_sized_secret(Value::Text("nope".into()), "ml_kem_768_sk", 5)
        .expect_err("a text value is not a byte string");
    assert!(matches!(
        err,
        BundleError::WrongValueType {
            field: "ml_kem_768_sk",
            expected: "byte string",
        }
    ));
}

#[test]
fn take_sized_public_rejects_a_non_bytes_cbor_value_naming_the_field() {
    let err = take_sized_public(Value::Integer(7.into()), "ml_kem_768_pk", 3)
        .expect_err("an integer is not a byte string");
    assert!(matches!(
        err,
        BundleError::WrongValueType {
            field: "ml_kem_768_pk",
            expected: "byte string",
        }
    ));
}

#[test]
fn take_sized_public_round_trips_and_rejects_a_wrong_length() {
    let ok = take_sized_public(Value::Bytes(vec![1, 2, 3]), "ml_kem_768_pk", 3)
        .expect("exact length must be accepted");
    assert_eq!(ok, vec![1, 2, 3]);

    let err = take_sized_public(Value::Bytes(vec![1, 2]), "ml_kem_768_pk", 3)
        .expect_err("short input must be rejected");
    assert!(matches!(
        err,
        BundleError::WrongKeySize {
            field: "ml_kem_768_pk",
            expected: 3,
            got: 2,
        }
    ));
}

#[test]
fn take_fixed_bytes_into_rejects_a_non_bytes_cbor_value() {
    let mut out = [0u8; 4];
    let err = take_fixed_bytes_into(Value::Text("nope".into()), "x25519_sk", &mut out)
        .expect_err("a text value is not a byte string");
    assert!(matches!(
        err,
        BundleError::WrongValueType {
            field: "x25519_sk",
            expected: "byte string",
        }
    ));
}

// --- set_once (#566) -----------------------------------------------

/// A duplicate field must not drop its already-decoded value unwiped
/// (#566). `set_once`'s `v` argument is fully evaluated before the
/// duplicate check runs, so the rejected copy is live at that point.
///
/// This pins the REJECTION and that the first value stands. It does
/// NOT by itself pin the wipe: this exact assertion set passes
/// unchanged with the `v.zeroize()` call deleted from `set_once`
/// (verified by mutation). `set_once_wipes_the_rejected_value_not_the_first`
/// below is the test that catches that deletion.
#[test]
fn a_duplicate_field_is_rejected_and_the_first_value_stands() {
    let mut slot: Option<String> = Some("first".to_string());
    let err = set_once(&mut slot, "second".to_string(), KEY_DISPLAY_NAME)
        .expect_err("second write must be rejected");
    assert!(matches!(err, BundleError::DuplicateField(KEY_DISPLAY_NAME)));
    assert_eq!(slot.as_deref(), Some("first"), "the first value must stand");
}

/// Test-only `Zeroize` conformer that records, through a flag that
/// outlives the value itself, whether `zeroize()` was called on it.
///
/// Needed because `set_once` consumes its rejected `v` by value and
/// drops it before returning: there is no way to inspect the moved-in
/// value afterwards from the caller, only a side channel that survives
/// the drop. `Rc<Cell<bool>>` is that channel — cloning it before the
/// move gives the test a handle into the value `set_once` goes on to
/// wipe and drop.
struct WipeRecorder(std::rc::Rc<std::cell::Cell<bool>>);

impl Zeroize for WipeRecorder {
    fn zeroize(&mut self) {
        self.0.set(true);
    }
}

/// Pins the wipe CALL itself, not just the rejection-and-first-value-
/// stands behavior the test above covers.
///
/// `crate::cbor::wipe_calls()` cannot be used here: it is bumped only
/// from `SecretEntries`/`SecretValueTree::drop`, and `set_once`'s bare
/// `Zeroize::zeroize()` call touches neither.
///
/// Verified by mutation: deleting the `v.zeroize()` line in `set_once`
/// makes `second_wiped.get()` read `false` and this test fail, while
/// the test above keeps passing unchanged — proving that one does not,
/// by itself, pin the wipe.
#[test]
fn set_once_wipes_the_rejected_value_not_the_first() {
    let first_wiped = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut slot: Option<WipeRecorder> = Some(WipeRecorder(first_wiped.clone()));

    let second_wiped = std::rc::Rc::new(std::cell::Cell::new(false));
    let v = WipeRecorder(second_wiped.clone());
    let err = set_once(&mut slot, v, KEY_DISPLAY_NAME).expect_err("second write must be rejected");

    assert!(matches!(err, BundleError::DuplicateField(KEY_DISPLAY_NAME)));
    assert!(
        second_wiped.get(),
        "the REJECTED (second) value's zeroize() must have been called"
    );
    assert!(
        !first_wiped.get(),
        "the value that STANDS must not be wiped"
    );
}
