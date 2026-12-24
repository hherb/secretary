//! Unit tests for §4.2's repeated-value rules (#600).
//!
//! Two layers, and both are needed. [`first_repeat_index`] and its
//! boolean form [`has_repeat`] are tested directly because they are the
//! single expression of the rule that both directions call, so their
//! edge cases (empty, single, non-adjacent input) belong with them
//! rather than being re-discovered per call site.
//! [`check_no_repeated_array_values`] is tested over a whole
//! [`Manifest`] because the interesting property is not the scan but
//! WHICH arrays it is applied to — four of five, with `recipients` the
//! documented exception.

use super::*;
use crate::vault::manifest::test_support::populated_manifest;

// ---- has_repeat ------------------------------------------------------

#[test]
fn has_repeat_is_false_for_distinct_values() {
    assert!(!has_repeat(vec![3u8, 1, 2]));
}

#[test]
fn has_repeat_is_false_for_empty_and_single_element_inputs() {
    // `windows(2)` yields nothing below length 2, so both are `false` —
    // asserted rather than assumed, because a rewrite reaching for
    // `ids[0] == ids[1]` panics on exactly these two inputs and every
    // real manifest array can legitimately be empty (`minimal_manifest`
    // has three).
    assert!(!has_repeat(Vec::<u8>::new()));
    assert!(!has_repeat(vec![7u8]));
}

#[test]
fn has_repeat_finds_a_repeat_on_the_first_adjacent_pair() {
    assert!(has_repeat(vec![1u8, 1, 2]));
}

#[test]
fn has_repeat_finds_a_repeat_on_the_last_adjacent_pair() {
    // Distinct from the case above, and both are needed: with a
    // two-element input a full adjacent scan and an `ids[0] == ids[1]`
    // check are the same function, so neither alone separates them.
    assert!(has_repeat(vec![1u8, 2, 2]));
}

#[test]
fn has_repeat_finds_a_repeat_the_input_order_separates() {
    // `[1, 2, 1]` has no equal ADJACENT pair as given, so an
    // adjacent-pair scan without a sort misses it. The implementation
    // has used a seen-set rather than a sort since #903; this test and
    // `has_repeat_works_on_the_uuid_arrays_it_is_actually_called_with`
    // (the same order-separated shape at the production type) are what
    // red a rewrite back to an unsorted adjacent scan.
    assert!(has_repeat(vec![1u8, 2, 1]));
}

#[test]
fn has_repeat_works_on_the_uuid_arrays_it_is_actually_called_with() {
    // The production instantiation is `[u8; 16]`, not `u8`: `Ord` on a
    // fixed-size array is lexicographic over the elements, which is the
    // 16-byte bytewise compare §4.2 names. Exercised so the generic is
    // pinned at the type the four call sites use.
    assert!(has_repeat(vec![[0x01u8; 16], [0x02; 16], [0x01; 16]]));
    assert!(!has_repeat(vec![[0x01u8; 16], [0x02; 16], [0x03; 16]]));
}

// ---- first_repeat_index ----------------------------------------------

#[test]
fn first_repeat_index_is_none_for_distinct_and_empty_inputs() {
    assert_eq!(first_repeat_index(vec![3u8, 1, 2]), None);
    assert_eq!(first_repeat_index(Vec::<u8>::new()), None);
}

#[test]
fn first_repeat_index_names_the_later_entry_in_caller_order() {
    // `[5, 1, 5]`: the repeat is at index 2, and it is not adjacent to the
    // entry it repeats. A sorted-order position would be 1.
    assert_eq!(first_repeat_index(vec![5u8, 1, 5]), Some(2));
    // The FIRST position at which any value recurs, not the first pair of
    // a value: 1 recurs at index 3 before 2 recurs at index 4.
    assert_eq!(first_repeat_index(vec![2u8, 1, 7, 1, 2]), Some(3));
}

// ---- check_no_repeated_array_values ----------------------------------

#[test]
fn a_distinct_manifest_passes() {
    // The control. Without it every rejection test below would be
    // satisfied by a check that rejected every manifest.
    assert!(check_no_repeated_array_values(&populated_manifest()).is_ok());
}

#[test]
fn a_repeated_block_uuid_is_rejected() {
    let mut m = populated_manifest();
    m.blocks[1].block_uuid = m.blocks[0].block_uuid;
    assert!(matches!(
        check_no_repeated_array_values(&m),
        Err(ManifestError::EncodeDuplicateBlockUuid { index: 1 })
    ));
}

#[test]
fn a_repeated_block_uuid_names_the_later_entry_in_caller_order() {
    // `index: 2` against the test above's `1`, so the pair reds a constant
    // index (#903). The fixture's blocks are `[0xb1.., 0xa2..]`; repeating
    // `blocks[1]` at the end sorts to `[0xa2, 0xa2, 0xb1]`, where the
    // repeat sits at position 1, so an index read off a sorted copy reds.
    let mut m = populated_manifest();
    let dup = m.blocks[1].clone();
    m.blocks.push(dup);
    assert!(matches!(
        check_no_repeated_array_values(&m),
        Err(ManifestError::EncodeDuplicateBlockUuid { index: 2 })
    ));
}

#[test]
fn a_repeated_trash_block_uuid_is_rejected() {
    let mut m = populated_manifest();
    let dup = m.trash[0].clone();
    m.trash.push(dup);
    assert!(matches!(
        check_no_repeated_array_values(&m),
        Err(ManifestError::EncodeDuplicateTrashUuid { index: 1 })
    ));
}

#[test]
fn a_repeated_trash_block_uuid_names_the_later_entry_in_caller_order() {
    // `[0xde, 0xff, 0xde]`: caller-order index 2, while a sorted copy
    // `[0xde, 0xde, 0xff]` would put the repeat at position 1.
    let mut m = populated_manifest();
    let first = m.trash[0].clone();
    let mut other = first.clone();
    other.block_uuid = [0xff; super::super::UUID_LEN];
    m.trash.push(other);
    m.trash.push(first);
    assert!(matches!(
        check_no_repeated_array_values(&m),
        Err(ManifestError::EncodeDuplicateTrashUuid { index: 2 })
    ));
}

#[test]
fn the_block_and_trash_duplicate_messages_name_the_entry() {
    assert_eq!(
        ManifestError::EncodeDuplicateBlockUuid { index: 4 }.to_string(),
        "cannot encode: blocks[4] repeats the block_uuid of an earlier entry"
    );
    assert_eq!(
        ManifestError::EncodeDuplicateTrashUuid { index: 2 }.to_string(),
        "cannot encode: trash[2] repeats the block_uuid of an earlier entry"
    );
}

#[test]
fn a_repeated_vector_clock_device_uuid_is_rejected() {
    let mut m = populated_manifest();
    m.vector_clock[1].device_uuid = m.vector_clock[0].device_uuid;
    // `None` names the top-level array (#611): without it the error could
    // not tell this repeat from one in any block's summary.
    assert!(matches!(
        check_no_repeated_array_values(&m),
        Err(ManifestError::EncodeVectorClockDuplicateDevice { block_index: None })
    ));
}

#[test]
fn a_repeated_device_uuid_in_a_non_first_block_summary_is_rejected() {
    // Planted in `blocks[1]`, not `blocks[0]`, and that index is the
    // point of the test: §4.2 constrains "**each** block's" summary, so
    // a walk that checks only the first block is a divergence no
    // `blocks[0]` fixture can detect.
    let mut m = populated_manifest();
    let first = m.blocks[1].vector_clock_summary[0].device_uuid;
    m.blocks[1].vector_clock_summary[1].device_uuid = first;
    assert!(matches!(
        check_no_repeated_array_values(&m),
        Err(ManifestError::EncodeVectorClockDuplicateDevice {
            block_index: Some(1)
        })
    ));
}

#[test]
fn a_repeated_device_uuid_in_the_first_block_summary_is_rejected() {
    // The DUAL of the test above, and it was missing until the #608
    // review measured its absence. Every summary fixture in this tree —
    // this file, `encode/tests/uniqueness.rs`, the KAT corpus row and
    // Section MUQ's `_WRITER_CASES` — planted its repeat in `blocks[1]`,
    // deliberately, to catch a walk scoped to `blocks[0]`. Nothing caught
    // the mirror image: `for block in m.blocks.iter().skip(1)` passed the
    // ENTIRE workspace (2081 tests) and `conformance.py`'s 25/25.
    //
    // A two-sided property needs a fixture at each end. `has_repeat`'s
    // own tests already apply that discipline WITHIN an array
    // (`..._on_the_first_adjacent_pair` / `..._on_the_last_adjacent_pair`);
    // this is the same discipline ACROSS blocks.
    let mut m = populated_manifest();
    let first = m.blocks[0].vector_clock_summary[0].device_uuid;
    m.blocks[0].vector_clock_summary[1].device_uuid = first;
    // `Some(0)`, against the test above's `Some(1)`: the pair reds a
    // constant index as well as the loop-scope mutation (#611).
    assert!(matches!(
        check_no_repeated_array_values(&m),
        Err(ManifestError::EncodeVectorClockDuplicateDevice {
            block_index: Some(0)
        })
    ));
}

#[test]
fn the_vector_clock_duplicate_message_names_the_array() {
    // The point of #611: a caller debugging a 200-block manifest must be
    // told WHICH array repeats, not merely that some vector clock does.
    assert_eq!(
        ManifestError::EncodeVectorClockDuplicateDevice { block_index: None }.to_string(),
        "cannot encode: vector_clock contains duplicate device_uuid"
    );
    assert_eq!(
        ManifestError::EncodeVectorClockDuplicateDevice {
            block_index: Some(3)
        }
        .to_string(),
        "cannot encode: blocks[3].vector_clock_summary contains duplicate device_uuid"
    );
}

#[test]
fn a_repeated_recipient_contact_uuid_is_accepted() {
    // §4.2's ONE exception, and the reason this check enumerates four
    // arrays rather than walking all five: a repeated `contact_uuid`
    // denotes no additional grant. A "consistency" edit that folds
    // `recipients` in would narrow a v1-frozen decoder — the read side
    // accepts these bodies and must keep doing so — and reds here first.
    let mut m = populated_manifest();
    m.blocks[1].recipients[1] = m.blocks[1].recipients[0];
    assert!(
        check_no_repeated_array_values(&m).is_ok(),
        "a repeated contact_uuid is §4.2's documented exception"
    );
}
