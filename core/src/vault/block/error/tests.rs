//! `From<CanonicalError> for BlockError` mapping tests.

use crate::vault::block::*;
use crate::vault::canonical::CanonicalError;

/// `From<CanonicalError> for BlockError` must preserve both fields of
/// `CapacityBoundExceeded` unchanged (#547 round 2, N4). The error path
/// itself is unreachable by construction on today's `Value` variant set
/// (see `size.rs`'s tests), which is why this constructs the
/// `CanonicalError` directly rather than driving it through
/// `encode_canonical_map` — but the `From` mapping is ordinary code
/// with no such excuse, and had zero coverage before this test.
#[test]
fn canonical_error_capacity_bound_exceeded_maps_to_block_error() {
    let err = CanonicalError::CapacityBoundExceeded {
        actual: 42,
        bound: 17,
    };
    match BlockError::from(err) {
        BlockError::CanonicalSizeBoundExceeded { actual, bound } => {
            assert_eq!(actual, 42);
            assert_eq!(bound, 17);
        }
        other => panic!("expected CanonicalSizeBoundExceeded, got {other:?}"),
    }
}
/// `From<CanonicalError> for BlockError` must carry `DuplicateKey`'s ordinal
/// through unchanged (#586). Same standing as the test above: the
/// mapping is ordinary code, and every sibling arm has a
/// direct-construction test precisely because a mis-mapped or
/// value-dropping arm leaves the whole workspace green.
#[test]
fn canonical_error_duplicate_key_maps_to_block_error() {
    match BlockError::from(CanonicalError::DuplicateKey { index: 3 }) {
        BlockError::CanonicalDuplicateKey { index } => assert_eq!(index, 3),
        other => panic!("expected CanonicalDuplicateKey, got {other:?}"),
    }
}
