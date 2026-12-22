//! The corpus must DISCRIMINATE #590's first, positional classifier from
//! today's decisive one (#624).
//!
//! That first classifier read the CBOR head at the first differing byte.
//! When the divergence lands inside a string payload, an ordinary character
//! is misread as a head, and `Manifest::unknown` keys are wire data, so a
//! peer could choose which wrong cause a v1 client printed. The in-crate unit
//! tests pin the decisive classifier against that; this pins that the
//! CROSS-LANGUAGE corpus carries a row on which the two classifiers disagree,
//! so its `Unclassified` there is a contract `conformance.py` must meet as
//! well. The four `keyorder__*` reversals did not (measured in #624):
//! they diverge on a key head, which both rules read as `Unclassified`.

use secretary_core::vault::manifest::{decode_manifest, ManifestError, NonCanonicalCause};

use super::assert::cause_name;
use super::fixture_path;

/// A reimplementation of #590's positional rule: the cause the head at
/// `input[at]` would suggest, read as if `at` were an item boundary.
///
/// The decisive `ArraySortOrder` arm the first version also had is left out:
/// this is only ever applied to rows the decisive classifier did not
/// attribute to array order.
fn positional_cause(input: &[u8], at: usize) -> NonCanonicalCause {
    let head = input[at];
    let (major, ai) = (head >> 5, head & 0x1F);
    if head == 0xFF || (ai == 31 && (2..=5).contains(&major)) {
        return NonCanonicalCause::IndefiniteLength;
    }
    if (24..=27).contains(&ai) && major != 7 {
        let width = 1usize << (ai - 24);
        let Some(arg) = input.get(at + 1..at + 1 + width) else {
            return NonCanonicalCause::Unclassified;
        };
        let value = arg.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        // The shortest form for `value` needs fewer bytes than were used.
        let shortest = match value {
            0..=23 => 0,
            24..=0xFF => 1,
            0x100..=0xFFFF => 2,
            0x1_0000..=0xFFFF_FFFF => 4,
            _ => 8,
        };
        if shortest < width {
            return NonCanonicalCause::NonShortestForm;
        }
    }
    NonCanonicalCause::Unclassified
}

/// Over the committed fixture: the reimplementation agrees with the decoder
/// on every row whose divergence IS a head (the control, without which a
/// broken reimplementation would make the second half vacuous), and the rows
/// where it disagrees are exactly the payload-byte row.
#[test]
fn the_corpus_discriminates_the_positional_classifier() {
    let raw = std::fs::read_to_string(fixture_path()).expect("fixture");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("fixture JSON");

    let mut head_rows = 0usize;
    let mut discriminating: Vec<String> = Vec::new();
    for row in doc["rows"].as_array().expect("rows") {
        let label = row["label"].as_str().expect("label");
        let Some(want) = row["expect_cause"].as_str() else {
            continue;
        };
        if want == cause_name(NonCanonicalCause::ArraySortOrder) {
            continue;
        }
        let body = hex::decode(row["manifest_body_hex"].as_str().expect("body")).expect("hex");
        let at = match decode_manifest(&body) {
            Err(ManifestError::NonCanonicalEncoding { at: Some(at), .. }) => at,
            other => panic!("row {label:?}: expected a located re-encode rejection, got {other:?}"),
        };
        let positional = cause_name(positional_cause(&body, at));
        if want == cause_name(NonCanonicalCause::Unclassified) {
            if positional != want {
                discriminating.push(label.to_string());
            }
        } else {
            assert_eq!(
                positional, want,
                "row {label:?}: the reimplemented positional rule must agree where the \
                 divergence is a real head, or it is not a faithful control"
            );
            head_rows += 1;
        }
    }

    // Rules 2 and 3 at three levels each.
    assert_eq!(
        head_rows, 6,
        "control rows the reimplementation was checked on"
    );
    assert_eq!(
        discriminating,
        ["keyorder__payload_byte"],
        "the rows on which #590's positional classifier would name a cause the \
         decoder does not -- exactly the payload-byte row (#624)"
    );
}
