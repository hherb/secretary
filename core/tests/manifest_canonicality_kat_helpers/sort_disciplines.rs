//! The two fixture-independent array sort-discipline tests, moved verbatim
//! out of `manifest_canonicality_kat.rs` (#623) when the second one would
//! have taken that entry file past the project's 500-line guideline.
//!
//! Both compute their bodies fresh from the current `base_manifest` rather
//! than replaying committed bytes, so they still pin the five disciplines if
//! the fixture is deleted.

use secretary_core::vault::manifest::{decode_manifest, ManifestError, NonCanonicalCause};

use super::build::{base_manifest, reverse_array, swap_tail};
use super::cases::{Level, SortedArray};

/// The five §4.2 array sort disciplines are ENFORCED, each with the cause
/// that names it, and the corpus carrying them is not vacuous (#595, #613).
///
/// Three halves, and the third arrived with #613. Every corpus row carries
/// three entries in all five arrays (two until #623), but "three entries, in
/// order" is only evidence that sorted input is ACCEPTED. This reverses each
/// array in turn and asserts the decoder REJECTS -- so no-op'ing
/// `parse_manifest_map`'s order checks, or `encode_manifest`'s sort, fails
/// here. Before #595, all five arrays were empty or single-element in every
/// row, so both could be removed with the whole suite green.
///
/// The third half is the CAUSE. Until #613 this asserted only `is_err()`,
/// which every other §4.2 rejection also satisfies -- so a classifier that
/// stopped attributing array disorder and fell through to `Unclassified`
/// passed here unchanged. That mattered because `NonCanonicalCause::
/// ArraySortOrder`'s whole claim is that it is DECISIVE, read off the
/// parsed `Manifest` rather than off a divergence position.
///
/// **Deliberately kept even though `arraysort__*` now covers the same five
/// arrays.** These two are not redundant: the corpus rows replay COMMITTED
/// bytes, this computes them fresh from the current `base_manifest`, and
/// the reversal is the single shared `reverse_array` so the two cannot
/// drift. Delete the fixture entirely and the five disciplines are still
/// pinned here.
#[test]
fn array_sort_disciplines_are_enforced_and_not_vacuous() {
    let body = {
        let m = base_manifest(Level::Top);
        secretary_core::vault::manifest::encode_manifest(&m)
            .expect("encode")
            .expose()
            .to_vec()
    };
    decode_manifest(&body).expect("baseline: the unreversed fixture must decode");

    for array in SortedArray::ALL {
        let mutated = reverse_array(&body, array);
        assert_ne!(
            mutated, body,
            "reversing {array:?} produced an identical body -- the case is \
             vacuous"
        );
        let err = decode_manifest(&mutated).expect_err(&format!(
            "{array:?} reversed was ACCEPTED -- §4.2's sort discipline for \
             it is not enforced"
        ));
        match err {
            ManifestError::NonCanonicalEncoding { cause, .. } => assert_eq!(
                cause,
                NonCanonicalCause::ArraySortOrder,
                "{array:?} reversed was rejected, but the cause was \
                 {cause:?} -- ArraySortOrder is DECISIVE (read off the parsed \
                 Manifest by `classify::arrays_are_sorted`), so anything else \
                 means the classifier stopped attributing array disorder"
            ),
            other => panic!(
                "{array:?} reversed must be rejected by the §4.3 step-4 \
                 re-encode comparison, got {other}"
            ),
        }
    }
}

/// A sort check that reads only the FIRST PAIR of an array is not
/// conformant, and the corpus can tell (#623).
///
/// Until #623 every array in `base_manifest` held exactly two entries, so a
/// full adjacent scan and an `ids[0] <= ids[1]` check were the same
/// function: replacing the Python reader's sort predicate with a
/// first-pair-only check left every `conformance.py` section green. A
/// REVERSAL of three entries does not fix that on its own -- it still
/// disturbs the first pair -- so the `arraysort__*_tail` rows swap the LAST
/// two entries instead. This pins both halves: every array is long enough
/// for that swap (`swap_tail` refuses fewer than three), and the swap is
/// still rejected as `ArraySortOrder` though the first pair stays in order.
#[test]
fn a_tail_swap_leaves_the_first_pair_sorted_and_is_still_rejected() {
    let m = base_manifest(Level::Top);
    let body = secretary_core::vault::manifest::encode_manifest(&m)
        .expect("encode")
        .expose()
        .to_vec();

    for array in SortedArray::ALL {
        let mutated = swap_tail(&body, array);
        assert_ne!(mutated, body, "{array:?}: the tail swap is a no-op");
        let swapped = decode_manifest(&mutated);
        let err = swapped.expect_err(&format!(
            "{array:?} with its last two entries swapped was ACCEPTED -- the \
             sort check reads only part of the array"
        ));
        match err {
            ManifestError::NonCanonicalEncoding { cause, .. } => assert_eq!(
                cause,
                NonCanonicalCause::ArraySortOrder,
                "{array:?} tail-swapped was rejected with {cause:?}, not \
                 ArraySortOrder -- `classify::arrays_are_sorted` reads only \
                 part of the array"
            ),
            other => panic!("{array:?} tail-swapped: unexpected rejection {other}"),
        }
    }
}
