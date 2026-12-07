use super::*;

/// `canonical_error_to_card_error` must map `CapacityBoundExceeded` to
/// `CardError::Malformed`, not silently drop it (#547 round 2, N4). The
/// error path itself is unreachable by construction on today's `Value`
/// variant set (see `size.rs`'s tests), which is why this constructs
/// the `CanonicalError` directly rather than driving it through
/// `encode_canonical_map` — but the mapping function is ordinary code
/// with no such excuse, and had zero coverage before this test. `actual`
/// / `bound` are discarded by design (`CardError::Malformed` only ever
/// carries a `&'static str` literal), so this asserts on the resulting
/// variant and message rather than on numbers that were never threaded
/// through.
#[test]
fn canonical_error_capacity_bound_exceeded_maps_to_card_error() {
    let err = CanonicalError::CapacityBoundExceeded {
        actual: 42,
        bound: 17,
    };
    match canonical_error_to_card_error(err) {
        CardError::CanonicalSizeBoundExceeded { actual, bound } => {
            assert_eq!((actual, bound), (42, 17));
        }
        other => panic!("expected CanonicalSizeBoundExceeded, got {other:?}"),
    }
}

/// #586's arm, live on the card path since #602. It is still not
/// reachable from `ContactCard`'s PUBLIC API — every key the card
/// encodes is a fixed `KEY_*` literal — so this constructs the
/// `CanonicalError` directly, as the `CapacityBoundExceeded` test above
/// does. `card_encode_path_rejects_a_duplicate_key` is the companion
/// that drives the real encoder and asserts this same variant and
/// ordinal, so the mapping is pinned from both ends.
#[test]
fn canonical_error_duplicate_key_maps_to_card_error() {
    let err = CanonicalError::DuplicateKey { index: 2 };
    match canonical_error_to_card_error(err) {
        CardError::CanonicalDuplicateKey { index } => assert_eq!(index, 2),
        other => panic!("expected CanonicalDuplicateKey, got {other:?}"),
    }
}

/// The rule-4 arms are their own variants, not folded onto `Malformed`.
///
/// Until #641 both folded onto `CardError::Malformed(&'static str)`, which is
/// fine while nothing reads the distinction and wrong the moment a rule token
/// does: rule 4 would report as `wrong_type` against a `conformance.py` side
/// that names it exactly, manufacturing a divergence out of a mapping choice.
#[test]
fn canonical_rule_four_errors_keep_their_own_card_variants() {
    let float = CardError::from(CanonicalError::FloatRejected { field: "<root>" });
    assert!(
        matches!(float, CardError::FloatRejected { field: "<root>" }),
        "expected FloatRejected, got {float:?}"
    );
    let tag = CardError::from(CanonicalError::TagRejected { field: "<root>" });
    assert!(
        matches!(tag, CardError::TagRejected),
        "expected TagRejected, got {tag:?}"
    );
}
