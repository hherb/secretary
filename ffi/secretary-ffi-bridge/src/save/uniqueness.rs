//! The one rule on a [`BlockInput`](super::BlockInput)'s records that this
//! crate states and does not enforce: no two share a `record_uuid` (#770).
//!
//! The bridge has no `InvalidArgument` error and trusts its caller, so the
//! two binding wrappers reject a repeat before they call
//! [`save_block`](super::save_block). Both call the function below, so the
//! rule has one implementation.

use std::collections::HashSet;

/// Position of the first `record_uuid` that repeats an earlier one, or
/// `None` when all are distinct.
///
/// The position is an ordinal into the caller's own list, so an error can
/// name the offending entry without carrying the uuid.
pub fn first_repeated_record_uuid(uuids: impl IntoIterator<Item = [u8; 16]>) -> Option<usize> {
    let mut seen = HashSet::new();
    uuids.into_iter().position(|uuid| !seen.insert(uuid))
}

#[cfg(test)]
mod tests {
    use super::first_repeated_record_uuid;

    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];
    const C: [u8; 16] = [0xC3; 16];

    #[test]
    fn distinct_uuids_have_no_repeat() {
        assert_eq!(first_repeated_record_uuid([]), None);
        assert_eq!(first_repeated_record_uuid([A]), None);
        assert_eq!(first_repeated_record_uuid([A, B, C]), None);
    }

    #[test]
    fn a_repeat_is_reported_at_the_later_position() {
        assert_eq!(first_repeated_record_uuid([A, A]), Some(1));
        assert_eq!(first_repeated_record_uuid([A, B, A]), Some(2));
        assert_eq!(first_repeated_record_uuid([A, B, C, B]), Some(3));
    }

    #[test]
    fn the_first_of_several_repeats_is_reported() {
        assert_eq!(first_repeated_record_uuid([A, B, B, A]), Some(2));
        assert_eq!(first_repeated_record_uuid([A, A, A]), Some(1));
    }

    proptest::proptest! {
        /// Plants one repeat in a list of distinct uuids, at every pair of
        /// positions the draw reaches.
        #[test]
        fn a_planted_repeat_is_found_where_it_was_planted(
            distinct in proptest::collection::hash_set(proptest::prelude::any::<[u8; 16]>(), 1..6),
            source in proptest::prelude::any::<proptest::sample::Index>(),
            gap in proptest::prelude::any::<proptest::sample::Index>(),
        ) {
            let mut uuids: Vec<[u8; 16]> = distinct.into_iter().collect();
            proptest::prop_assert_eq!(first_repeated_record_uuid(uuids.iter().copied()), None);

            let source = source.index(uuids.len());
            // Any position after `source`, the end of the list included.
            let planted_at = source + 1 + gap.index(uuids.len() - source);
            uuids.insert(planted_at, uuids[source]);
            proptest::prop_assert_eq!(
                first_repeated_record_uuid(uuids.iter().copied()),
                Some(planted_at)
            );
        }
    }
}
