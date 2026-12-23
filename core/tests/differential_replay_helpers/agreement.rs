//! Whether the Rust and Python verdicts on one input AGREE. Pure.
//!
//! Lifted out of `differential_replay_full_corpus`'s loop (#655) so the rules
//! that decide the test's outcome are unit-tested without a Python process,
//! and so #641 (more token-compared targets) and #646 (a narrower tolerance)
//! edit a function rather than the body of the one test that runs the corpus.
//! The message text is unchanged from the loop it came from.

use secretary_core::crypto::secret::SecretBytes;
use secretary_core::vault::manifest::RuleToken;

use super::python_bridge::PyOutcome;
use super::rust_decoder::RustRejection;
use super::seed_binding::both_reject_naming;
use super::targets::Target;
use super::tolerance::tokens_agree;

/// The outcome of comparing one input's two verdicts.
#[derive(Debug, PartialEq)]
pub enum Judgement {
    Agree,
    /// The two implementations disagree. The message says how.
    Disagree(String),
    /// No COMPARABLE verdict could be obtained. Never a verdict — always a
    /// test failure, reported ahead of disagreements.
    Harness(String),
}

/// Compare `rust` and `python` for one input of `target`. Private: the
/// replay calls [`judge_bound`], so it cannot drop the label binding (#721).
fn judge(
    target: Target,
    rust: &Result<SecretBytes, RustRejection>,
    python: &PyOutcome,
) -> Judgement {
    // A harness failure is not a verdict, so it never reaches the agreement
    // match below: that match reads a Rust `Err` beside a `PyOutcome::Reject`
    // as "both implementations rejected", and a Python crash or timeout
    // establishes nothing at all about the input.
    if let PyOutcome::Harness(msg) = python {
        return Judgement::Harness(msg.clone());
    }
    // The Rust twin (#701): `internal_error` is this implementation failing
    // (a `CborEncode` / size-bound fault), not a rule the input broke, so it
    // is no more a verdict than Python's `status: error` is. Every tokened
    // target's error type maps those arms to it, so this one check covers them all.
    if let Err(r) = rust {
        if r.token == Some(RuleToken::InternalError.as_str()) {
            return Judgement::Harness(format!(
                "the Rust side failed internally, so this input has no Rust verdict: {}",
                r.detail
            ));
        }
    }

    // An UNCLASSIFIED target used to be a harness failure here (#662 review),
    // since a target in neither list was otherwise scored loose. It no longer
    // compiles: `Target::comparison` is an exhaustive match (#664).
    let token_compared = target.is_token_compared();

    // A missing token on a token-compared target is a harness failure, never
    // an ordinary disagreement: it means the harness cannot tell whether the
    // two agree, not that they differ. This must run BEFORE the `ok` match
    // below, which treats a missing token as a plain "false" — i.e. as a
    // (potentially misleading) disagreement rather than as "we don't know."
    if token_compared {
        if let (Err(r), PyOutcome::Reject { rule, .. }) = (rust, python) {
            if r.token.is_none() || rule.is_none() {
                return Judgement::Harness(format!(
                    "token-compared target rejected with a missing rule \
                     token (rust={:?}, python={:?}). Give the raising site a token \
                     rather than allowlisting this input.",
                    r.token, rule
                ));
            }
        }
    }

    let ok = match (rust, python) {
        // Both reject. For a token-compared target, agreement requires the two
        // to have named the SAME rule -- or for vault-format §4.2 to have left
        // their order free. This arm was an unconditional `true` until #634,
        // which is why #618's two live divergences and #621's third one were
        // all invisible to the harness that exists to catch exactly them.
        (Err(r), PyOutcome::Reject { rule, .. }) => {
            if !token_compared {
                true
            } else {
                match (r.token, rule.as_deref()) {
                    (Some(rt), Some(pt)) => tokens_agree(target, rt, pt),
                    // Default-deny: unreachable after the missing-token guard
                    // above, and never agreement if it were reached.
                    _ => false,
                }
            }
        }
        // Both accept: for the crash-only target compare nothing; for the
        // rest, compare re-encoded bytes. `.expose()` reads through the
        // wrapper; it does not materialise a second copy the way `.to_vec()`
        // would.
        (Ok(r_bytes), PyOutcome::Accept(p_bytes)) => {
            target.is_crash_only() || r_bytes.expose() == p_bytes.as_slice()
        }
        // Mismatch: one accepted, one rejected.
        _ => false,
    };
    if ok {
        return Judgement::Agree;
    }
    Judgement::Disagree(format!(
        "rust={} python={}",
        match rust {
            Ok(v) => format!("Ok({} bytes)", v.len()),
            Err(e) => format!("Err({:?}) {}", e.token, e.detail),
        },
        match python {
            PyOutcome::Accept(v) => format!("Ok({} bytes)", v.len()),
            PyOutcome::Reject { rule, detail } => format!("Rejected({:?}) {}", rule, detail),
            PyOutcome::Harness(_) => unreachable!("returned above"),
        },
    ))
}

/// [`judge`] with one more requirement on a label-bound seed (#721): both
/// sides must reject naming `expected`, the one rule it breaks. A pair
/// [`tokens_agree`] would tolerate is a disagreement here, since a seed that
/// breaks one rule leaves no order to be free. `expected = None` is `judge`.
pub fn judge_bound(
    target: Target,
    expected: Option<&str>,
    rust: &Result<SecretBytes, RustRejection>,
    python: &PyOutcome,
) -> Judgement {
    match (judge(target, rust, python), expected) {
        (Judgement::Agree, Some(want)) if !both_reject_naming(want, rust, python) => {
            Judgement::Disagree(format!(
                "label-bound seed: both sides must reject naming {want:?}, rust={:?} python={:?}",
                rust.as_ref().err().and_then(|r| r.token),
                match python {
                    PyOutcome::Reject { rule, .. } => Some(rule.clone()),
                    _ => None,
                }
            ))
        }
        (judgement, _) => judgement,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPARED: Target = Target::ManifestBody;
    // `contact_card` (#641/#691) and `bundle_file` (#641) became
    // token-compared; any target that stays loose and is not the crash-only
    // target works here, and `manifest_file` is the last one.
    const UNCOMPARED: Target = Target::ManifestFile;

    fn rust_ok(bytes: &[u8]) -> Result<SecretBytes, RustRejection> {
        Ok(SecretBytes::new(bytes.to_vec()))
    }

    fn rust_err(token: Option<&'static str>) -> Result<SecretBytes, RustRejection> {
        Err(RustRejection {
            token,
            detail: "rust-detail".into(),
        })
    }

    fn py_reject(rule: Option<&str>) -> PyOutcome {
        PyOutcome::Reject {
            rule: rule.map(str::to_owned),
            detail: "py-detail".into(),
        }
    }

    #[test]
    fn the_two_fixture_targets_sit_on_either_side_of_the_classification() {
        assert!(COMPARED.is_token_compared());
        assert!(!UNCOMPARED.is_token_compared());
        assert!(!UNCOMPARED.is_crash_only());
    }

    #[test]
    fn a_python_harness_failure_is_never_a_verdict() {
        let python = PyOutcome::Harness("boom".into());
        assert_eq!(
            judge(UNCOMPARED, &rust_err(None), &python),
            Judgement::Harness("boom".into())
        );
    }

    /// #701: `InternalError` is Rust failing, not a rule, so it is a harness
    /// failure however Python answered, matching Python's own `status: error`.
    /// Before the fix an agreeing pair scored `Agree` and the rest `Disagree`.
    #[test]
    fn a_rust_internal_error_is_never_a_verdict() {
        let internal = rust_err(Some(RuleToken::InternalError.as_str()));
        for target in [COMPARED, UNCOMPARED, Target::ContactCard] {
            for python in [
                py_reject(Some(RuleToken::InternalError.as_str())),
                py_reject(Some("wrong_type")),
                py_reject(None),
                PyOutcome::Accept(b"ab".to_vec()),
            ] {
                assert!(
                    matches!(judge(target, &internal, &python), Judgement::Harness(_)),
                    "{target}: {python:?}"
                );
            }
        }
    }

    #[test]
    fn both_rejecting_an_uncompared_target_agrees_whatever_the_tokens() {
        assert_eq!(
            judge(
                UNCOMPARED,
                &rust_err(None),
                &py_reject(Some("missing_field"))
            ),
            Judgement::Agree
        );
    }

    #[test]
    fn a_missing_token_on_a_compared_target_is_a_harness_failure_on_either_side() {
        for (rust, python) in [
            (rust_err(None), py_reject(Some("missing_field"))),
            (rust_err(Some("missing_field")), py_reject(None)),
        ] {
            assert!(matches!(
                judge(COMPARED, &rust, &python),
                Judgement::Harness(_)
            ));
        }
    }

    #[test]
    fn equal_tokens_on_a_compared_target_agree() {
        assert_eq!(
            judge(
                COMPARED,
                &rust_err(Some("missing_field")),
                &py_reject(Some("missing_field"))
            ),
            Judgement::Agree
        );
    }

    #[test]
    fn two_different_ordered_tokens_on_a_compared_target_disagree() {
        match judge(
            COMPARED,
            &rust_err(Some("rule4_tag_or_float")),
            &py_reject(Some("duplicate_map_key")),
        ) {
            Judgement::Disagree(msg) => assert!(
                msg.contains("rule4_tag_or_float") && msg.contains("duplicate_map_key"),
                "{msg}"
            ),
            other => panic!("{other:?}"),
        }
    }

    /// The tolerance at its CALL SITE. `tokens_agree`'s own tests pin the
    /// predicate, but nothing here did: `tokens_agree(rt, pt)` rewritten as
    /// `rt == pt` left every test in this module green, and only the full
    /// corpus replay, through its one witness input, noticed (#662 review).
    /// #646 narrowed the relation behind this line, and the reason `judge` was lifted out of
    /// the corpus loop was to test it without Python.
    #[test]
    fn a_phase_dependent_pair_on_a_compared_target_agrees() {
        // #621's witness pair: vault-format §4.2 leaves its order free.
        assert_eq!(
            judge(
                COMPARED,
                &rust_err(Some("array_sort_order")),
                &py_reject(Some("rule2_indefinite_length"))
            ),
            Judgement::Agree
        );
    }

    /// `malformed_cbor` outranks every rule, so even on the licensed target
    /// it is never a tolerated mismatch (§4.2's well-formedness precondition;
    /// PR #673 review). This is the call-site twin of the breadth test: the
    /// pair below is `undefined` in a manifest body, which Python names at
    /// its scan and `ciborium` lets through to the re-encode.
    #[test]
    fn malformed_cbor_against_a_phase_dependent_token_disagrees_on_the_licensed_target() {
        assert!(matches!(
            judge(
                COMPARED,
                &rust_err(Some("non_canonical_unclassified")),
                &py_reject(Some("malformed_cbor"))
            ),
            Judgement::Disagree(_)
        ));
    }

    /// Rule 4 outranks every re-encode-visible fault (vault-format §4.2
    /// ordering 1, settled for rules 1-3 by #646), so a reader that let the
    /// sort check answer first is a disagreement even on the licensed
    /// target. Until #646 the per-token predicate scored this pair as
    /// agreement.
    #[test]
    fn rule4_against_a_reencode_visible_token_disagrees_on_the_licensed_target() {
        assert!(matches!(
            judge(
                COMPARED,
                &rust_err(Some("rule4_tag_or_float")),
                &py_reject(Some("array_sort_order"))
            ),
            Judgement::Disagree(_)
        ));
    }

    /// An unrecognised token is a DISAGREEMENT, not a harness failure: the
    /// missing-token guard catches only `None`, and a typo'd token must still
    /// red the run rather than read as tolerated.
    #[test]
    fn an_unknown_token_on_a_compared_target_is_a_disagreement() {
        assert!(matches!(
            judge(
                COMPARED,
                &rust_err(Some("array_sort_order")),
                &py_reject(Some("not_a_real_token"))
            ),
            Judgement::Disagree(_)
        ));
    }

    /// The tolerance is per TARGET (#641). A pair that agrees on
    /// `manifest_body` is a disagreement on a compared target the licence
    /// does not reach: a `block_file` sort check mis-reported as a repeat must
    /// red. The first assertion keeps the pair one §4.2 frees on
    /// `manifest_body`; without it a pair that disagrees everywhere (this
    /// test used `container_malformed` until the PR #722 review) passes
    /// whatever the per-target licence does.
    #[test]
    fn a_phase_dependent_pair_on_an_unlicensed_compared_target_disagrees() {
        const UNLICENSED: Target = Target::BlockFile;
        assert!(UNLICENSED.is_token_compared());
        let rust = rust_err(Some("array_sort_order"));
        let py = py_reject(Some("repeated_array_value"));
        assert_eq!(judge(COMPARED, &rust, &py), Judgement::Agree);
        assert!(matches!(
            judge(UNLICENSED, &rust, &py),
            Judgement::Disagree(_)
        ));
    }

    /// `record` is compared strictly (#641): its canonical-form faults share
    /// one coarse token in both languages, so no phase-dependent pair is
    /// needed, or tolerated.
    #[test]
    fn record_is_compared_strictly() {
        const RECORD: Target = Target::Record;
        assert!(RECORD.is_token_compared());
        assert!(matches!(
            judge(
                RECORD,
                &rust_err(Some("non_canonical_unclassified")),
                &py_reject(Some("wrong_type"))
            ),
            Judgement::Disagree(_)
        ));
    }

    #[test]
    fn both_accepting_agrees_only_on_identical_bytes() {
        assert_eq!(
            judge(
                UNCOMPARED,
                &rust_ok(b"ab"),
                &PyOutcome::Accept(b"ab".to_vec())
            ),
            Judgement::Agree
        );
        assert!(matches!(
            judge(
                UNCOMPARED,
                &rust_ok(b"ab"),
                &PyOutcome::Accept(b"ac".to_vec())
            ),
            Judgement::Disagree(_)
        ));
    }

    #[test]
    fn the_crash_only_target_compares_no_bytes() {
        assert!(Target::VaultToml.is_crash_only());
        assert_eq!(
            judge(
                Target::VaultToml,
                &rust_ok(b""),
                &PyOutcome::Accept(b"anything".to_vec())
            ),
            Judgement::Agree
        );
    }

    #[test]
    fn one_accepting_and_one_rejecting_disagree_in_both_directions() {
        assert!(matches!(
            judge(UNCOMPARED, &rust_ok(b"ab"), &py_reject(None)),
            Judgement::Disagree(_)
        ));
        assert!(matches!(
            judge(
                UNCOMPARED,
                &rust_err(None),
                &PyOutcome::Accept(b"ab".to_vec())
            ),
            Judgement::Disagree(_)
        ));
    }

    /// #721: the tolerated group-D pair is a disagreement on a seed bound to
    /// one of its members, as is the same wrong token on both sides.
    #[test]
    fn a_bound_seed_must_name_its_bound_token_on_both_sides() {
        let want = Some("array_sort_order");
        let tolerated = (
            rust_err(Some("repeated_array_value")),
            py_reject(Some("array_sort_order")),
        );
        assert_eq!(
            judge(COMPARED, &tolerated.0, &tolerated.1),
            Judgement::Agree
        );
        assert!(matches!(
            judge_bound(COMPARED, want, &tolerated.0, &tolerated.1),
            Judgement::Disagree(_)
        ));
        let both_wrong = (rust_err(Some("wrong_type")), py_reject(Some("wrong_type")));
        assert!(matches!(
            judge_bound(COMPARED, want, &both_wrong.0, &both_wrong.1),
            Judgement::Disagree(_)
        ));
        let both_right = (rust_err(want), py_reject(want));
        assert_eq!(
            judge_bound(COMPARED, want, &both_right.0, &both_right.1),
            Judgement::Agree
        );
        assert_eq!(
            judge_bound(COMPARED, None, &tolerated.0, &tolerated.1),
            Judgement::Agree
        );
    }
}
