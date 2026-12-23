//! Unit tests for the classifier's byte-level primitives: `first_divergence`
//! and the CBOR argument helpers. Moved verbatim out of `classify/tests.rs`
//! (#813).

use super::*;

// ---------------------------------------------------------------------------
// first_divergence
// ---------------------------------------------------------------------------

#[test]
fn first_divergence_reports_the_first_differing_index() {
    assert_eq!(first_divergence(&[1, 2, 3], &[1, 9, 3]), Some(1));
    assert_eq!(first_divergence(&[9, 2, 3], &[1, 2, 3]), Some(0));
}

#[test]
fn first_divergence_is_none_when_one_buffer_is_a_prefix_of_the_other() {
    // `zip` stops at the shorter buffer, so a pure length difference has no
    // differing PAIR. Documented as `None` rather than silently reported as
    // the truncation point, which would be a different claim.
    assert_eq!(first_divergence(&[1, 2], &[1, 2, 3]), None);
    assert_eq!(first_divergence(&[1, 2, 3], &[1, 2]), None);
    assert_eq!(first_divergence(&[], &[1]), None);
}

#[test]
fn first_divergence_is_none_for_identical_buffers() {
    assert_eq!(first_divergence(&[1, 2, 3], &[1, 2, 3]), None);
}

// ---------------------------------------------------------------------------
// argument_width / read_argument / is_shortest_form
// ---------------------------------------------------------------------------

/// `argument_width` is total: every value that is not an argument width
/// answers `None` rather than underflowing the `additional - 24`
/// subtraction, which panics under `debug-assertions` (`core/fuzz` sets
/// it). Its sibling `is_shortest_form` was written to the same standard.
#[test]
fn argument_width_is_total_over_every_additional_information_value() {
    assert_eq!(argument_width(AI_ARG_ONE_BYTE), Some(1));
    assert_eq!(argument_width(AI_ARG_TWO_BYTE), Some(2));
    assert_eq!(argument_width(AI_ARG_FOUR_BYTE), Some(4));
    assert_eq!(argument_width(AI_ARG_EIGHT_BYTE), Some(8));

    for additional in (0..=AI_MAX_INLINE).chain(28..=AI_INDEFINITE) {
        assert_eq!(
            argument_width(additional),
            None,
            "additional information {additional} is not an argument width"
        );
    }
}

/// Fail-safe on a value that is not an argument width: report "shortest",
/// so an unexpected head goes to `Unclassified` rather than being announced
/// as a non-shortest-form violation it is not.
#[test]
fn a_value_that_is_not_an_argument_width_is_treated_as_shortest() {
    for additional in [0u8, AI_MAX_INLINE, 28, AI_INDEFINITE] {
        assert!(
            is_shortest_form(0, additional),
            "additional information {additional} is not an argument width and \
             must not be reported as a violation"
        );
    }
}

#[test]
fn read_argument_is_big_endian_at_every_width() {
    assert_eq!(read_argument(&[0x2A], AI_ARG_ONE_BYTE), Some(42));
    assert_eq!(read_argument(&[0x01, 0x00], AI_ARG_TWO_BYTE), Some(256));
    assert_eq!(
        read_argument(&[0x00, 0x01, 0x00, 0x00], AI_ARG_FOUR_BYTE),
        Some(65_536)
    );
    assert_eq!(
        read_argument(&[0, 0, 0, 1, 0, 0, 0, 0], AI_ARG_EIGHT_BYTE),
        Some(1 << 32)
    );
}

#[test]
fn read_argument_reads_only_its_own_width() {
    // Trailing bytes belong to the payload, not the argument.
    assert_eq!(
        read_argument(&[0x2A, 0xFF, 0xFF], AI_ARG_ONE_BYTE),
        Some(42)
    );
}

#[test]
fn read_argument_rejects_a_width_it_was_not_given() {
    assert_eq!(read_argument(&[0x2A], 0), None);
    assert_eq!(read_argument(&[0x2A], AI_INDEFINITE), None);
}
