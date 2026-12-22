//! Cross-language corpus for `docs/vault-format.md` §4.2's repeated-value
//! rules — the manifest's four uniqueness invariants, and the one
//! documented exception.
//!
//! **Scope, and why this is a SEPARATE corpus from
//! `manifest_canonicality_kat`.** That corpus covers §4.2's per-rule
//! table: five *per-item encoding* rules, spliced into a forward-compat
//! `unknown` bag at three nesting levels. The rules here are
//! *array-level*: they constrain the relationship BETWEEN sibling
//! elements, which no per-item rule can express. The two are also
//! independent — a sortedness check passes for a repeated element,
//! because `[x, x]` **is** sorted — so neither corpus subsumes the other,
//! and folding these rows into that one would have required loosening its
//! `7 shapes x 3 levels = 21` invariant, itself a pin against a fixture
//! of 21 identical rows.
//!
//! **What §4.2 states, and what this pins (#594).** Repeated values are
//! forbidden in four of the five sorted arrays, and a reader rejects
//! them: `device_uuid` within `vector_clock` or within any
//! `vector_clock_summary`, `block_uuid` within `blocks`, and `block_uuid`
//! within `trash`. `recipients` is the explicit exception — a repeated
//! `contact_uuid` is accepted and round-trips, since it denotes no
//! additional grant. That exception is a row here too, not an omission:
//! a corpus carrying only rejections passes against a decoder that
//! rejects everything.
//!
//! **The §4.3 step-4 re-encode structurally cannot see any of this**, which
//! is why the rules need their own pin. A body carrying `[x, x]` parses to
//! `[x, x]` and re-encodes to `[x, x]`, byte for byte. This is the same
//! trap `rule4_float` documents in the sibling corpus — a rule that reads
//! like it falls out of the round-trip and does not — and it is exactly
//! what `conformance.py`'s `py_decode_manifest` got wrong: it enforced the
//! sort disciplines, ended with the re-encode, and accepted all four
//! repeat shapes that `decode_manifest` rejects (#594).
//!
//! **Fixture bodies are built by post-hoc `ciborium` surgery (#600 is
//! CLOSED).** They used to be built by handing `encode_manifest` a
//! `Manifest` carrying the repeat — the cheapest correct source of
//! ground-truth bytes while the encoder declined to enforce §4.2's writer
//! half. The tripwire the paragraph here used to describe then fired
//! exactly as written: `encode_case` panicked at its `encode_manifest`
//! call, in the generator AND in `manifest_uniqueness_kat_replays`'s
//! rebuild-and-compare. The four rejecting bodies are now produced the way
//! a non-conformant peer would have to produce them — encode the
//! all-distinct baseline, then edit one field in the bytes — following
//! `array_sort_disciplines_are_enforced_and_not_vacuous`, which does the
//! same for the sort disciplines and for the same reason.
//!
//! **The fixture did not change.** Every row's bytes are byte-identical to
//! the ones #594 generated; `manifest_uniqueness_kat_replays` asserts that
//! against the committed JSON on every run, and the two ACCEPT rows
//! additionally assert that surgery and `encode_manifest` agree byte for
//! byte, which is what stops the surgery path from quietly redefining what
//! the corpus contains.
//!
//! **The corpus pins BOTH directions now.** §4.2's repeated-value
//! paragraph is a writer obligation as well as a reader one ("writers MUST
//! NOT emit them and readers MUST reject them"), so every row asserts the
//! encoder's verdict alongside the decoder's, each against its own
//! [`ManifestError`] variant — the encode side has its own
//! `Encode*` variants, deliberately (see their docs).
//!
//! **Do not cite #586 for this.** An earlier version of this comment did,
//! and it was wrong in a way that mattered: #586 is scoped to
//! `CanonicalMap::push` accepting a duplicate **map key**, and its proposed
//! fix ("reject adjacent equal keys after the sort in
//! `CanonicalMap::serialize`") operates on keys only. Closing #586 exactly
//! as specified would not touch duplicate array **elements** and would not
//! make this generator fail — so the tripwire the paragraph above describes
//! did not exist under that citation. Same class, different rule; #600 is
//! the array-level twin (#599 review).
//!
//! **Layout (#612).** The table, the body builder, the surgery helpers and
//! the `#[ignore]`d generator live in `manifest_uniqueness_kat_helpers/`,
//! which this binary declares as a module rather than a second test
//! target; this file keeps only the replay.
//!
//! [`ManifestError`]: secretary_core::vault::manifest::ManifestError

#![forbid(unsafe_code)]

use secretary_core::vault::manifest::decode_manifest;

mod manifest_uniqueness_kat_helpers;

use helpers::build::{base_manifest, encode_case};
use helpers::cases::{Verdict, CASES};
use helpers::fixture_path;
use manifest_uniqueness_kat_helpers as helpers;

/// Replay the corpus, and prove the corpus itself is what it claims to be.
///
/// **The second half is the point, and it was missing (#599 review).** The
/// first version of this test asserted only
/// `decode_manifest(&body).is_ok() == expect_accept`, with both operands
/// read out of the fixture. That is satisfied by a fixture whose four
/// REJECT bodies are a single garbage byte — demonstrated by execution, the
/// test stayed green — and by one whose `recipients` row has been quietly
/// swapped for a duplicate-`blocks` body, which deletes §4.2's only
/// exception from the corpus. Label-set equality catches a dropped or
/// renamed row; nothing looked at the bytes.
///
/// So every row's body is now rebuilt from [`CASES`] and
/// [`base_manifest`] and required to match the fixture byte for
/// byte, and each REJECT row must produce the specific [`ManifestError`]
/// variant §4.2 assigns it. A hand-edited fixture reds here; a row rejected
/// for an unrelated reason reds here. This is the in-Rust counterpart of
/// the control section MUQ carries on the Python side, and of
/// `array_sort_disciplines_are_enforced_and_not_vacuous` in the sibling
/// corpus — which builds its mutations at test time for the same reason.
///
/// Rebuilding through `encode_manifest` couples this test to the encoder,
/// deliberately: when #600 closed #586's class on the array-element side
/// (see this file's module doc), the rebuild failed here as well as in the
/// generator, which was the signal wanted rather than a silent divergence
/// between a frozen fixture and a changed encoder. The baseline still goes
/// through the encoder, so a future encoder change trips it the same way.
///
/// [`ManifestError`]: secretary_core::vault::manifest::ManifestError
#[test]
fn manifest_uniqueness_kat_replays() {
    let raw = std::fs::read_to_string(fixture_path()).expect(
        "fixture must exist -- generate it with:\n  \
         cargo test --release --workspace -- --ignored generate_manifest_uniqueness_kat --nocapture",
    );
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("fixture JSON");
    let rows = doc["rows"].as_array().expect("rows array");

    let mut labels: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    // Accumulated rather than asserted in the loop: a regression that moves
    // several positions at once is far more readable in one run than one
    // row at a time, and the Python section already reports this way.
    let mut issues: Vec<String> = Vec::new();

    for row in rows {
        let label = row["label"].as_str().expect("label");
        labels.insert(label.to_string());
        let body = hex::decode(row["manifest_body_hex"].as_str().expect("body")).expect("hex");
        let expect_accept = row["expect_accept"].as_bool().expect("expect_accept");

        let outcome = decode_manifest(&body);
        let got = outcome.is_ok();
        if got != expect_accept {
            issues.push(format!(
                "row {label:?}: expected accept={expect_accept}, got accept={got}"
            ));
        }
        if expect_accept {
            accepted += 1;
        } else {
            rejected += 1;
        }

        // The fixture must be the corpus the CASES table describes, not
        // merely a set of bodies that happen to produce the right verdicts.
        let Some(case) = CASES.iter().find(|c| c.label == label) else {
            // Label-set equality below reports this; skip the byte checks
            // rather than indexing into a table that has no such row.
            continue;
        };
        if case.verdict.accepts() != expect_accept {
            issues.push(format!(
                "row {label:?}: fixture says expect_accept={expect_accept}, CASES says {}",
                case.verdict.accepts()
            ));
        }
        let rebuilt = encode_case(case);
        if rebuilt != body {
            issues.push(format!(
                "row {label:?}: fixture body is not what CASES produces ({} vs {} bytes) -- \
                 the fixture has been hand-edited, or the encoder changed; regenerate with \
                 --ignored generate_manifest_uniqueness_kat",
                body.len(),
                rebuilt.len()
            ));
        }
        if let (Verdict::Reject { decode, .. }, Err(e)) = (&case.verdict, &outcome) {
            if !decode(e) {
                issues.push(format!(
                    "row {label:?}: rejected for the WRONG reason ({e:?}) -- the row is named \
                     for a §4.2 repeated-value rule, so a rejection from any other check \
                     leaves that rule untested"
                ));
            }
        }

        // ---- the WRITER half of the same rule (#600) ----------------
        //
        // §4.2 binds writers as well as readers, and until #600 this
        // codebase enforced only the reader half — `encode_manifest`
        // would emit, and `sign_manifest` sign, every one of the four
        // bodies above. Asserting it here rather than in a separate
        // test keeps one table as the single statement of what §4.2
        // requires in both directions.
        let mut mutated = base_manifest();
        (case.mutate)(&mut mutated);
        let encoded = secretary_core::vault::manifest::encode_manifest(&mutated);
        if encoded.is_ok() != case.verdict.accepts() {
            issues.push(format!(
                "row {label:?}: encode_manifest returned accept={}, expected {expect_accept} \
                 -- §4.2 binds writers as well as readers",
                encoded.is_ok()
            ));
        }
        match (&case.verdict, &encoded) {
            (Verdict::Reject { encode, .. }, Err(e)) if !encode(e) => issues.push(format!(
                "row {label:?}: encode_manifest rejected for the WRONG reason ({e:?})"
            )),
            // The ACCEPT rows carry the cross-check that keeps the
            // surgery path honest: where the encoder CAN still emit the
            // body, it must agree with what surgery produced, byte for
            // byte. Without it, `plant` could silently drift from
            // `mutate` and the corpus would pin whatever surgery
            // happened to build.
            //
            // Keyed on `Accept`, not on "no encode predicate" (#608
            // review): the old shape let one unrelated field switch this
            // cross-check off on an ACCEPT row, silently, and it is the
            // corpus's only defence against that drift.
            (Verdict::Accept, Ok(bytes)) if bytes.expose() != rebuilt.as_slice() => {
                issues.push(format!(
                    "row {label:?}: surgery and encode_manifest disagree ({} vs {} bytes) -- \
                     the `plant` closure has drifted from its `mutate`",
                    rebuilt.len(),
                    bytes.expose().len()
                ))
            }
            _ => {}
        }
    }

    // Both floors, for the reason the sibling corpus states: a reject-only
    // corpus passes against a decoder that rejects everything, and an
    // accept-only one against a decoder that accepts everything. The
    // `recipients` exception and the all-distinct control carry the accept
    // side here.
    assert!(
        accepted > 0,
        "corpus has no ACCEPT rows -- it would pass by rejecting everything"
    );
    assert!(
        rejected > 0,
        "corpus has no REJECT rows -- it would pass by accepting everything"
    );

    // Label-set equality, not a bare count: a fixture holding N copies of
    // one row satisfies a length check and proves nothing.
    let expected: std::collections::BTreeSet<String> =
        CASES.iter().map(|c| c.label.to_string()).collect();
    assert_eq!(
        labels, expected,
        "corpus label set must be exactly the CASES table"
    );

    assert!(
        issues.is_empty(),
        "manifest uniqueness corpus disagreements ({}):\n  {}",
        issues.len(),
        issues.join("\n  ")
    );
}
