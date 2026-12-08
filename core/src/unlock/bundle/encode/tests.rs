//! `to_canonical_cbor` and `canonical_error_to_bundle_error` tests.

use super::*;
use crate::unlock::bundle::generate;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// Migrating the bundle encode path to the borrowing `CanonicalMap`
/// mirror (#569) must not move a single on-disk byte. The four secret
/// keys stop being copied out of their `Sensitive` wrappers; the wire
/// form is identical.
///
/// This test replaces the retired `to_canonical_cbor_wipes_its_entry_list`:
/// that test asserted `to_canonical_cbor` incremented
/// `crate::cbor::wipe_calls()`, which was true only because the old
/// implementation built a `SecretEntries` and wiped it on drop. #569
/// removes that allocation entirely — elimination, not wiping — so
/// `to_canonical_cbor` no longer touches the wipe counter at all, and
/// the old assertion would now fail by construction. Byte-stability is
/// the property that matters post-migration; this test proves it.
#[test]
fn canonical_encoding_is_unchanged_by_the_borrowing_mirror() {
    let mut rng = ChaCha20Rng::from_seed([61u8; 32]);
    let bundle = generate("residue-test", 1_700_000_000_000, &mut rng);

    let encoded = bundle.to_canonical_cbor().expect("encode");
    let round_tripped = IdentityBundle::from_canonical_cbor(encoded.expose()).expect("decode");
    let re_encoded = round_tripped.to_canonical_cbor().expect("re-encode");
    assert_eq!(
        encoded, re_encoded,
        "encode -> decode -> encode must be byte-stable"
    );

    // The map's keys must come out in RFC 8949 4.2.1 order. Rather than
    // asserting a hardcoded key name, re-derive the expected order from
    // the decoded bytes and compare: this stays correct if a key is
    // ever added, and it fails loudly if the comparator regresses.
    let Value::Map(entries) =
        ciborium::de::from_reader::<Value, _>(encoded.expose()).expect("parse")
    else {
        panic!("bundle CBOR must be a map");
    };
    let keys: Vec<&str> = entries
        .iter()
        .map(|(k, _)| match k {
            Value::Text(s) => s.as_str(),
            other => panic!("non-text key: {other:?}"),
        })
        .collect();
    let mut expected = keys.clone();
    expected.sort_by_key(|k| (k.len(), *k));
    assert_eq!(keys, expected, "keys must be in (byte length, bytes) order");
}

/// #569's whole point, pinned directly: encode no longer WIPES because
/// it no longer COPIES. Neither of the two assertions in
/// [`canonical_encoding_is_unchanged_by_the_borrowing_mirror`] above
/// distinguishes the new borrowing body from the old
/// `SecretEntries`-wrapping one — byte-stability and key order both
/// held under the old implementation too (that is what made it safe to
/// migrate). Without this test, a future revert of `to_canonical_cbor`
/// back to `SecretEntries::new(vec![...])` + `encode_canonical_map`
/// leaves the entire suite green, `golden_vault_001_pinned` included —
/// exactly the "the mechanism is right, but nothing would notice if it
/// were removed" failure #557/#558 exist to close. This is the one
/// assertion a revert actually trips: `crate::cbor::wipe_calls()` is the
/// same counter [`secret_entries_drop_runs_wipe`](crate::unlock::bundle::decode::tests::hygiene::secret_entries_drop_runs_wipe) and
/// [`an_early_return_inside_the_field_loop_still_wipes`](crate::unlock::bundle::decode::tests::hygiene::an_early_return_inside_the_field_loop_still_wipes) use to prove
/// *decode* wipes; here it proves the opposite for *encode* — that the
/// counter does not move at all, because no `SecretEntries` (or any
/// other wipe-on-drop wrapper) is ever constructed on this path.
#[test]
fn to_canonical_cbor_touches_no_wipe_counter() {
    let mut rng = ChaCha20Rng::from_seed([62u8; 32]);
    let bundle = generate("no-copy-check", 1_700_000_000_001, &mut rng);

    let before = crate::cbor::wipe_calls();
    let _encoded = bundle.to_canonical_cbor().expect("encode");
    assert_eq!(
        crate::cbor::wipe_calls(),
        before,
        "to_canonical_cbor invoked a wipe — it must construct no \
         SecretEntries/SecretValueTree at all, since every value it \
         encodes borrows directly out of the bundle's own fields (#569)"
    );
}

/// The `SecretBytes` return type is what makes the wrap non-deletable
/// (#571). A `Vec<u8>` return would let a caller hold cleartext CBOR of
/// all four long-term secret keys with no wipe on drop, which is the
/// `SecretBytes::new(f()?)` shape #558 records as deletable with the
/// whole suite green.
///
/// This test does not observe the wipe — freed heap is not observable
/// from safe Rust. It pins the TYPE, which is what the compiler enforces.
#[test]
fn to_canonical_cbor_returns_a_zeroizing_wrapper() {
    let mut rng = ChaCha20Rng::from_seed([73u8; 32]);
    let bundle = generate("return-type-check", 1_700_000_000_003, &mut rng);
    let encoded: SecretBytes = bundle.to_canonical_cbor().expect("encode");
    // The `SecretBytes` ascription above is the pin that actually
    // fires: if the return type regressed to `Vec<u8>`, rustc reports a
    // mismatched-types error right there (verified by mutation) and
    // never reaches this line. `.expose()` below is a second, weaker
    // pin — it would itself fail to compile (no such method on
    // `Vec<u8>`) only if the ascription above were also removed.
    assert!(!encoded.expose().is_empty());
}

// --- canonical_error_to_bundle_error (#548 fix-round-1 G2) -------------
//
// Zero coverage before this section: three of its four arms are
// structurally unreachable from `to_canonical_cbor`'s own call into
// `to_canonical_vec` (#569 — previously `encode_canonical_map`; see that
// function's doc), so swapping any of the `FloatRejected` / `TagRejected`
// / `CapacityBoundExceeded` message literals, or mis-mapping one to the
// wrong `BundleError` variant, left every test in the workspace green.
// Modelled on
// `identity::card::canonical_error_capacity_bound_exceeded_maps_to_card_error`
// — construct each `CanonicalError` arm directly rather than driving it
// through the shared encoder, since three of the four cannot be reached
// that way at all.

#[test]
fn canonical_error_cbor_encode_maps_to_cbor_fault() {
    let fault = crate::cbor::CborFault {
        kind: crate::cbor::CborErrorKind::Syntax,
        offset: Some(7),
    };
    match canonical_error_to_bundle_error(CanonicalError::CborEncode(fault)) {
        BundleError::CborFault(got) => assert_eq!(got, fault),
        other => panic!("expected CborFault, got {other:?}"),
    }
}

#[test]
fn canonical_error_float_rejected_maps_to_bundle_error() {
    let err = CanonicalError::FloatRejected { field: "<root>" };
    match canonical_error_to_bundle_error(err) {
        BundleError::Malformed(msg) => {
            assert_eq!(msg, "float values are not permitted in canonical CBOR");
        }
        other => panic!("expected Malformed, got {other:?}"),
    }
}

#[test]
fn canonical_error_tag_rejected_maps_to_bundle_error() {
    let err = CanonicalError::TagRejected { field: "<root>" };
    match canonical_error_to_bundle_error(err) {
        BundleError::Malformed(msg) => {
            assert_eq!(msg, "CBOR tags are not permitted in canonical CBOR");
        }
        other => panic!("expected Malformed, got {other:?}"),
    }
}

#[test]
fn canonical_error_capacity_bound_exceeded_maps_to_bundle_error() {
    let err = CanonicalError::CapacityBoundExceeded {
        actual: 42,
        bound: 17,
    };
    match canonical_error_to_bundle_error(err) {
        BundleError::Malformed(msg) => {
            assert_eq!(
                msg,
                "canonical CBOR encode exceeded its reserved size bound"
            );
        }
        other => panic!("expected Malformed, got {other:?}"),
    }
}

/// #586's arm, which unlike its `identity::card` twin is structurally LIVE:
/// `IdentityBundle::to_canonical_cbor` really does route through
/// `to_canonical_vec`. Unreachable in practice only because all eleven
/// of its keys are fixed literals — a property of today's call site,
/// not of the mapping, which is why it gets the same
/// direct-construction test every sibling arm has.
#[test]
fn canonical_error_duplicate_key_maps_to_bundle_error() {
    let err = CanonicalError::DuplicateKey { index: 2 };
    match canonical_error_to_bundle_error(err) {
        BundleError::Malformed(msg) => {
            assert_eq!(msg, "duplicate CBOR map key in canonical encoding");
        }
        other => panic!("expected Malformed, got {other:?}"),
    }
}
