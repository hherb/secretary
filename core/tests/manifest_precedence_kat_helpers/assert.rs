//! Comparing a decoder verdict against a row's declared [`Expectation`].
//!
//! ONE implementation, called by the generator and by the replay, so the
//! two cannot drift onto two readings of the same column (#604's ruling
//! for the canonicality corpus, adopted here from the start).

use secretary_core::vault::manifest::ManifestError;

use super::build::PlantedBody;
use super::cases::{Case, Expect};

/// Everything the Rust replay asserts about one row: the [`Expect`] word
/// together with the data that word needs, and none it does not.
///
/// The assert-time counterpart of [`Expect`], which stays the WIRE
/// vocabulary the `expect` column spells. Borrowing (`'a`) is what lets the
/// replay build one straight from the parsed fixture without minting a
/// `&'static str` (#638). It replaces an `Expect` passed beside two
/// independent `Option`s, which made a duplicate with no key or no ordinal,
/// and a rule-4 or accept row carrying an ordinal, representable -- the
/// first caught only by `.expect()` panics, the second by nothing at all,
/// and present in every committed `rule4` row. The direct analogue of
/// `Verdict::{Accept, Reject { decode, encode }}` from #608's review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expectation<'a> {
    /// The body decodes.
    Accept,
    /// The decoder reports a repeat of `field`, at the ordinal of its
    /// SECOND occurrence within its own map.
    DuplicateKey { field: &'a str, index: usize },
    /// §6.2 rule 4's whole-body walk fires first.
    Rule4,
}

impl<'a> Expectation<'a> {
    /// What the case TABLE requires for `case`, whose planted body is
    /// `body` -- the ordinal comes from the surgery, never the decoder.
    pub fn for_case(case: &Case, body: &PlantedBody) -> Expectation<'static> {
        match case.expect() {
            Expect::Accept => Expectation::Accept,
            Expect::Rule4 => Expectation::Rule4,
            Expect::DuplicateKey => Expectation::DuplicateKey {
                field: case
                    .field()
                    .expect("a duplicate-key case names its level's key"),
                index: body
                    .dup_index
                    .expect("a duplicate-key case is planted, so the surgery reports an ordinal"),
            },
        }
    }

    /// The `expect` column's word.
    pub fn word(&self) -> Expect {
        match self {
            Expectation::Accept => Expect::Accept,
            Expectation::DuplicateKey { .. } => Expect::DuplicateKey,
            Expectation::Rule4 => Expect::Rule4,
        }
    }

    /// The `field` column: the repeated key, on the rows that report one.
    pub fn field(&self) -> Option<&'a str> {
        match self {
            Expectation::DuplicateKey { field, .. } => Some(field),
            _ => None,
        }
    }

    /// The `dup_index` column: the reported ordinal, on the rows that
    /// report one.
    pub fn index(&self) -> Option<usize> {
        match self {
            Expectation::DuplicateKey { index, .. } => Some(*index),
            _ => None,
        }
    }
}

/// A short rendering of what the decoder actually returned, for panic
/// messages. Deliberately not `Debug` on the whole error: the point of a
/// failure message here is which RULE fired, not the payload.
fn seen(err: &ManifestError) -> String {
    match err {
        ManifestError::DuplicateKey { field, index } => {
            format!("DuplicateKey {{ field: {field:?}, index: {index} }}")
        }
        ManifestError::Canonical(inner) => format!("Canonical({inner})"),
        other => format!("{other:?}"),
    }
}

/// Assert that `outcome` is exactly what §4.2's precedence paragraph
/// requires for a row.
///
/// Fail-closed in every arm: an unexpected rejection is a failure, and so
/// is an unexpected acceptance. The ordinal is checked exactly where the
/// row expects a duplicate, because [`Expectation`] carries one nowhere
/// else -- there is no other row shape for which the decoder reports one.
pub fn assert_precedence(
    label: &str,
    expect: Expectation<'_>,
    outcome: &Result<secretary_core::vault::manifest::Manifest, ManifestError>,
) {
    match (expect, outcome) {
        (Expectation::Accept, Ok(_)) => {}
        (Expectation::Accept, Err(e)) => panic!(
            "row {label}: the table says this body is valid, but the decoder rejected it \
             with {}",
            seen(e)
        ),

        (
            Expectation::DuplicateKey { field, index: want },
            Err(ManifestError::DuplicateKey { field: got, index }),
        ) => {
            assert_eq!(
                *got, field,
                "row {label}: the rejection must name the REPEATED key"
            );
            assert_eq!(
                *index, want,
                "row {label}: the rejection must report the ordinal of the SECOND \
                 occurrence, which is where the surgery inserted it"
            );
        }

        // The variant FAMILY, not the tight `CanonicalError::FloatRejected`
        // / `TagRejected` spellings -- those name a `pub(crate)` type this
        // integration test cannot reach, the same limit
        // `manifest_canonicality_kat_helpers::assert` documents for its
        // `FloatWalk` arm.
        //
        // It still discriminates the property under test, which is what
        // matters here: `ManifestError::Canonical` is the ONLY family
        // `reject_floats_and_tags` produces, and deleting that pre-pass
        // sends these rows to `parse_manifest_map`, which reports
        // `ManifestError::DuplicateKey` -- a different variant, so the
        // mutation reds. What it does NOT do is separate a rule-4
        // rejection from a `CanonicalError` raised at the step-4
        // re-encode; no row in this corpus reaches that far, because
        // every one of them is rejected earlier.
        //
        // **Consequence worth stating, because it is not obvious from
        // here:** this arm cannot tell a FLOAT row from a TAG row, so for
        // those rows `every_row_body_matches_the_case_its_label_names` is
        // the SOLE discriminator on the Rust side -- measured, by making
        // all the rule-4 bodies identical, which left this replay green
        // and red only the rebuild. Weakening that test takes the
        // float/tag distinction with it. Section MPR is unaffected: its
        // `NonCanonicalItem` detail names which of the two fired.
        (Expectation::Rule4, Err(ManifestError::Canonical(_))) => {}

        (want, Ok(_)) => panic!(
            "row {label}: §4.2 requires this body to be rejected as {}, but the decoder \
             ACCEPTED it",
            want.word().name()
        ),
        (want, Err(e)) => panic!(
            "row {label}: §4.2 requires {}, but the decoder reported {}. Both reject, so \
             nothing is unsafe -- but a reader that names a different rule from the one \
             the spec fixes is not interoperable, which is the whole subject of this \
             corpus.",
            want.word().name(),
            seen(e)
        ),
    }
}
