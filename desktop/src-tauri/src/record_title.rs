//! Record title / subtitle derivation for the three-pane record list (#526).
//!
//! # Security contract
//!
//! Deriving a row label means calling `expose_text` on fields that
//! `project_record` previously never read, so *which* fields are eligible is
//! a security decision, enforced here and nowhere else.
//!
//! The rule is an **allowlist**, not a denylist: a field name absent from
//! TITLE_NAMES is never rendered, so `password`, `totp_seed`, freeform
//! `notes`/`body`, and every name nobody has thought of yet are excluded by
//! construction rather than by enumeration. A denylist here would fail open —
//! it would ship a title for every name nobody thought to exclude — and that
//! is not how the gates in this repository are built. (`check-public-log-
//! hygiene.sh`'s rule 3 is a denylist, but an explicitly-labelled best-effort
//! one backing two default-deny rules, not a gate standing on its own.)
//!
//! labels_for_record applies the gate **before** `expose_text` is ever
//! called, so a non-allowlisted field's plaintext is never materialised at
//! all — not even into a discarded local. That ordering is a property of the
//! `gate` module's types, not of statement order (#534).
//!
//! Values are truncated to [`MAX_LABEL_CHARS`] here, in Rust, so an oversized
//! field never reaches the webview.

use secretary_ffi_bridge::Record;

/// Field names eligible to become a row's title, in priority order.
///
/// Adding a name here is a **security decision**: it asserts the field's
/// value is safe to display persistently in a list, unmasked, for as long as
/// the list is on screen. Unlike a revealed field it does not auto-hide.
///
/// Which makes it a **test** edit too — `title_names_are_pinned` asserts this
/// exact array. Without that pin, appending a seventh entry passed every test
/// in the tree, and this doc comment was the only thing standing between a new
/// name and a persistent, unmasked render of its plaintext (#526 review).
///
/// # `url` was considered and deliberately kept (#526 review, #532)
///
/// A URL can embed credentials in its authority — `https://admin:pw@host` —
/// so an allowlisted `url` field can put a password on screen persistently,
/// where the same bytes read through `reveal_field` would re-mask after
/// `REVEAL_AUTO_HIDE_MS`. Stripping the userinfo component was weighed and
/// **rejected**: a secrets manager cannot protect a user who stores a secret
/// in a field not meant to hold one, and a URL is the single most useful
/// row label for the login records that dominate a vault. Silently rewriting
/// what the user typed would also make the row disagree with the record.
/// Decision recorded here rather than in the issue so the next person to read
/// this array does not have to re-derive it.
const TITLE_NAMES: [&str; 6] = ["title", "name", "service", "username", "url", "key_id"];

/// Maximum characters of a field value that may reach the frontend as a label.
pub const MAX_LABEL_CHARS: usize = 120;

/// Last-resort row label when a record has neither an allowlisted value nor a
/// record type. `record_type` is genuinely optional in the editor ("Type
/// (optional)"), so this is reachable in ordinary use, not just under a wiped
/// handle — and an empty title renders as a blank, unidentifiable row and a
/// blank detail-pane heading (#526 review).
const UNTITLED_LABEL: &str = "Untitled record";

/// A record's derived row labels.
///
/// Secret-bearing → redacted `Debug`: both fields hold a decrypted field
/// value. See `dtos::browse`'s module doc.
///
/// **Plain `String`, unlike `Candidate::value`, and the boundary is
/// deliberate:** these two fields are the WIRE PAYLOAD. They are serialized
/// into `RecordDto` and shipped to the webview, so their contents are
/// already leaving the process by design. `Candidate` holds strictly more
/// than that — priority-race losers that never ship at all, and, for a value
/// longer than [`MAX_LABEL_CHARS`], the tail beyond the truncation point —
/// which is residue with no destination, hence `SecretString` there (#527).
/// The distinguishing property is "has a wire destination", not "is
/// sensitive"; wrapping these would be theatre, not hygiene.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordLabels {
    /// Never empty. Falls back to the record type, then to a fixed
    /// `UNTITLED_LABEL` constant.
    pub title: String,
    /// `"<field name>: <value>"`, or `None` when there is no second distinct
    /// allowlisted field.
    pub subtitle: Option<String>,
}

impl std::fmt::Debug for RecordLabels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordLabels")
            .field("title", &format_args!("<redacted>"))
            .field(
                "subtitle",
                &format_args!(
                    "{}",
                    if self.subtitle.is_some() {
                        "<redacted>"
                    } else {
                        "None"
                    }
                ),
            )
            .finish()
    }
}

use gate::{Candidate, TitleField};

/// The gate, as types (#534). A child module so that its private fields are
/// private to `labels_for_record` too: Rust privacy is module-subtree scoped,
/// so a struct defined in this file's own module would be constructible by a
/// literal anywhere in it, and the ordering would be a comment again.
///
/// The ONLY `expose_text` call in this file is [`TitleField::expose`], and the
/// only way to hold a `TitleField` is [`TitleField::classify`], which returns
/// one solely for an allowlisted name. So "expose first, classify later" does
/// not compile; it is not merely discouraged.
///
/// **What this does NOT close.** `FieldHandle::expose_text` is `pub` on the
/// bridge, so a direct `handle.expose_text()` written elsewhere in this file,
/// or in this crate, still compiles. The type pins the path that produces a
/// [`Candidate`], not every path that could read a field. Pinning that sink
/// crate-wide is #533. Like `Detail` (#500), this is a per-declaration
/// guarantee, not an absolute one.
mod gate {
    use secretary_core::crypto::secret::SecretString;
    use secretary_ffi_bridge::FieldHandle;

    /// Proof that `handle`'s name is in TITLE_NAMES, bound to that handle.
    ///
    /// Private fields and no `Clone`: mintable only by [`Self::classify`],
    /// spent by [`Self::expose`]. It borrows the handle it classified, so the
    /// proof cannot be presented for a different field.
    pub(crate) struct TitleField<'a> {
        rank: usize,
        name: String,
        handle: &'a FieldHandle,
    }

    impl<'a> TitleField<'a> {
        /// The allowlist gate. `None` for any name absent from TITLE_NAMES.
        /// Reads only the field's NAME, never its value.
        pub(crate) fn classify(handle: &'a FieldHandle) -> Option<Self> {
            let name = handle.name();
            super::allowlist_rank(&name).map(|rank| TitleField { rank, name, handle })
        }

        /// The binary-field gate, then the module's only `expose_text` call.
        /// Consumes the proof. `None` for a non-text field or a wiped handle.
        pub(crate) fn expose(self) -> Option<Candidate> {
            if !self.handle.is_text() {
                return None;
            }
            // Wrapped at the point of production, so the value is
            // `ZeroizeOnDrop`-covered for its whole life in the candidate
            // list, losers and truncated tails included (#527).
            // `SecretString::new` MOVES the String, so this adds no copy.
            let value = SecretString::new(self.handle.expose_text()?);
            Some(Candidate {
                rank: self.rank,
                name: self.name,
                value,
            })
        }
    }

    /// One allowlisted text field that cleared the gate, with its priority.
    ///
    /// A named struct rather than the `(usize, String, String)` this used to
    /// be: the two `String`s are adjacent and same-typed, so `push((rank,
    /// value, name))` compiled cleanly and silently swapped the label with the
    /// field name (#526 review). Its fields are private and its only
    /// production constructor is [`TitleField::expose`] (#534).
    pub(crate) struct Candidate {
        rank: usize,
        name: String,
        /// The field's decrypted plaintext, zeroize-on-drop.
        ///
        /// Not a bare `String`: the candidate list holds more than what
        /// ships. Priority-race losers never reach the frontend at all, and
        /// for a value longer than [`super::MAX_LABEL_CHARS`] only the
        /// truncated head does — so the tail is residue with no wire
        /// destination. `reveal.rs` beside this was hardened under #513's
        /// memory-hygiene pass and this code was not (#527).
        value: SecretString,
    }

    impl Candidate {
        pub(crate) fn rank(&self) -> usize {
            self.rank
        }

        pub(crate) fn name(&self) -> &str {
            &self.name
        }

        pub(crate) fn value(&self) -> &SecretString {
            &self.value
        }

        /// Test-only constructor for `select_labels`' unit tests, which
        /// cannot build a `FieldHandle`. The rank still comes from
        /// `allowlist_rank`, so a test cannot invent a rank or rank a name
        /// the gate would refuse.
        #[cfg(test)]
        pub(crate) fn for_test(name: &str, value: &str) -> Self {
            Candidate {
                rank: super::allowlist_rank(name).expect("test name must be allowlisted"),
                name: name.to_owned(),
                value: SecretString::new(value.to_owned()),
            }
        }
    }
}

/// Priority rank of `name` within TITLE_NAMES, or `None` if it is not
/// allowlisted. Lower rank wins. Matching is exact and case-sensitive —
/// `vault-format.md` §6.3.1 field names are lowercase, and accepting case
/// variants would widen the gate on names nobody reviewed.
pub(crate) fn allowlist_rank(name: &str) -> Option<usize> {
    TITLE_NAMES.iter().position(|candidate| *candidate == name)
}

/// Truncate to [`MAX_LABEL_CHARS`] on a character boundary.
fn truncate(value: &str) -> String {
    value.chars().take(MAX_LABEL_CHARS).collect()
}

/// The label shown when no allowlisted field yielded a usable value.
///
/// Truncated like any other label — `record_type` is user-authored and
/// unbounded — and never empty, so a row always has something to identify it.
fn fallback_title(record_type: &str) -> String {
    let trimmed = record_type.trim();
    if trimmed.is_empty() {
        UNTITLED_LABEL.to_owned()
    } else {
        truncate(trimmed)
    }
}

/// Pick title and subtitle from already-gated candidates.
///
/// Candidates arrive in whatever order the record yielded them; this function
/// sorts by rank. Values that are empty **or whitespace-only** are skipped, so
/// a present-but-blank field cannot produce a blank row — `is_empty()` alone
/// let a lone `" "` through and rendered an unidentifiable row (#526 review).
/// Surviving values are trimmed for display for the same reason.
///
/// The subtitle comes from the first candidate whose *name* differs from the
/// title's. In production, names are unique — `core`'s `Record` stores fields
/// in a `BTreeMap` keyed by name — so this is simply "the next-ranked
/// candidate"; the distinct-name check is defence-in-depth for direct callers
/// of this function, which the unit tests are.
pub(crate) fn select_labels(record_type: &str, mut candidates: Vec<Candidate>) -> RecordLabels {
    candidates.retain(|c| !c.value().expose().trim().is_empty());
    candidates.sort_by_key(Candidate::rank);

    let Some(first) = candidates.first() else {
        return RecordLabels {
            title: fallback_title(record_type),
            subtitle: None,
        };
    };
    let title = truncate(first.value().expose().trim());

    let subtitle = candidates
        .iter()
        .find(|c| c.name() != first.name())
        .map(|c| format!("{}: {}", c.name(), truncate(c.value().expose().trim())));

    RecordLabels { title, subtitle }
}

/// Derive a record's row labels, gating **before** any plaintext is exposed.
///
/// The security property is an ordering: the allowlist and `is_text` checks
/// both precede `expose_text`, so a non-allowlisted or binary field's
/// plaintext is never materialised — not even into a local that is
/// immediately dropped.
///
/// **How it is enforced.** By the types in `gate` (#534), not by this
/// function's statement order: a `Candidate` can only come out of
/// `TitleField::expose`, which runs both checks, and a `TitleField` only out
/// of `TitleField::classify`. No test could do this job. `title_path` in
/// `tests/ipc_integration.rs` pins the OUTPUT half black-box (a
/// non-allowlisted field's plaintext never reaches the serialized DTO), but
/// materialise-then-discard is invisible from the wire, so a reordered gate
/// produced byte-identical output with every test green. See `gate`'s doc for
/// what the type does not close.
///
/// Not unit-testable either way: `Record` cannot be constructed outside the
/// bridge (`Record::new` is `pub(crate)`), so `title_path` drives the real
/// read path over a real vault instead of calling this function directly.
pub fn labels_for_record(record: &Record) -> RecordLabels {
    let candidates: Vec<Candidate> = (0..record.field_count())
        .filter_map(|i| record.field_at(i))
        .filter_map(|handle| TitleField::classify(&handle)?.expose())
        .collect();
    select_labels(&record.record_type(), candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `rank` must equal the rank the gate assigns `name`; asserted, so a
    /// test cannot fabricate a candidate the gate would rank differently.
    fn cand(rank: usize, name: &str, value: &str) -> Candidate {
        let c = Candidate::for_test(name, value);
        assert_eq!(
            c.rank(),
            rank,
            "test rank disagrees with the gate for {name}"
        );
        c
    }

    // ---- allowlist_rank: the security gate ----

    #[test]
    fn title_names_are_pinned() {
        // The allowlist's CONTENTS, not just its behaviour. Every other test
        // here is satisfied by a SUPERSET: appending "recovery_phrase" leaves
        // all six existing ranks unchanged, is absent from every deny list,
        // and passes the whole suite — while rendering that field's plaintext
        // persistently and unmasked in the record list. Widening the gate must
        // cost a deliberate edit here, where the security claim is reviewed.
        assert_eq!(
            TITLE_NAMES,
            ["title", "name", "service", "username", "url", "key_id"],
            "TITLE_NAMES changed — is every name still safe to render \
             persistently and unmasked? See this module's doc comment."
        );
    }

    #[test]
    fn every_allowlisted_name_ranks_in_declaration_order() {
        assert_eq!(allowlist_rank("title"), Some(0));
        assert_eq!(allowlist_rank("name"), Some(1));
        assert_eq!(allowlist_rank("service"), Some(2));
        assert_eq!(allowlist_rank("username"), Some(3));
        assert_eq!(allowlist_rank("url"), Some(4));
        assert_eq!(allowlist_rank("key_id"), Some(5));
    }

    #[test]
    fn secret_bearing_names_are_not_allowlisted() {
        for name in [
            "password",
            "key_secret",
            "private_key",
            "passphrase",
            "totp_seed",
        ] {
            assert_eq!(
                allowlist_rank(name),
                None,
                "{name} must never be title-eligible"
            );
        }
    }

    #[test]
    fn freeform_names_are_not_allowlisted() {
        // `notes` / `body` can hold anything the user typed.
        assert_eq!(allowlist_rank("notes"), None);
        assert_eq!(allowlist_rank("body"), None);
    }

    #[test]
    fn unknown_names_default_deny() {
        assert_eq!(allowlist_rank("recovery_code"), None);
        assert_eq!(allowlist_rank(""), None);
        assert_eq!(allowlist_rank("USERNAME"), None, "match is case-sensitive");
    }

    // ---- select_labels ----

    #[test]
    fn empty_candidates_fall_back_to_record_type() {
        let out = select_labels("login", vec![]);
        assert_eq!(out.title, "login");
        assert_eq!(out.subtitle, None);
    }

    #[test]
    fn lowest_rank_wins_regardless_of_field_order() {
        let out = select_labels(
            "login",
            vec![cand(3, "username", "alice"), cand(0, "title", "Bank")],
        );
        assert_eq!(out.title, "Bank");
        assert_eq!(out.subtitle.as_deref(), Some("username: alice"));
    }

    #[test]
    fn subtitle_uses_a_different_name_not_a_repeat_of_the_title_field() {
        // Two fields both named `username` yield one subtitle candidate, not two,
        // and the name used for the title is never reused.
        let out = select_labels(
            "login",
            vec![cand(3, "username", "alice"), cand(3, "username", "bob")],
        );
        assert_eq!(out.title, "alice");
        assert_eq!(out.subtitle, None);
    }

    #[test]
    fn single_candidate_yields_no_subtitle() {
        let out = select_labels("login", vec![cand(4, "url", "https://x.test")]);
        assert_eq!(out.title, "https://x.test");
        assert_eq!(out.subtitle, None);
    }

    #[test]
    fn values_are_truncated_to_the_cap() {
        let long = "a".repeat(MAX_LABEL_CHARS + 50);
        let out = select_labels("login", vec![cand(1, "name", &long)]);
        assert_eq!(out.title.chars().count(), MAX_LABEL_CHARS);
    }

    #[test]
    fn truncation_is_char_safe_for_multibyte_values() {
        // Slicing by byte index would panic mid-codepoint.
        let long = "é".repeat(MAX_LABEL_CHARS + 10);
        let out = select_labels("login", vec![cand(1, "name", &long)]);
        assert_eq!(out.title.chars().count(), MAX_LABEL_CHARS);
    }

    #[test]
    fn subtitle_is_also_truncated() {
        let long = "b".repeat(MAX_LABEL_CHARS + 50);
        let out = select_labels(
            "login",
            vec![cand(0, "title", "T"), cand(3, "username", &long)],
        );
        let subtitle = out.subtitle.expect("subtitle present");
        // "username: " prefix is not part of the value cap.
        assert_eq!(
            subtitle,
            format!("username: {}", "b".repeat(MAX_LABEL_CHARS))
        );
    }

    #[test]
    fn empty_value_is_ignored_and_falls_through() {
        // A present-but-empty allowlisted field must not produce a blank row.
        let out = select_labels(
            "login",
            vec![cand(0, "title", ""), cand(3, "username", "alice")],
        );
        assert_eq!(out.title, "alice");
        assert_eq!(out.subtitle, None);
    }

    // ---- blank / missing values (#526 review) ----

    #[test]
    fn whitespace_only_value_is_ignored_like_an_empty_one() {
        // `is_empty()` alone let these through and rendered a blank row that
        // the user could neither identify nor distinguish from its neighbours.
        for blank in [" ", "\t", "\n", "   \t\n "] {
            let out = select_labels(
                "login",
                vec![cand(0, "title", blank), cand(3, "username", "alice")],
            );
            assert_eq!(out.title, "alice", "blank {blank:?} won the title");
            assert_eq!(out.subtitle, None);
        }
    }

    #[test]
    fn a_lone_whitespace_value_falls_back_rather_than_blanking_the_row() {
        let out = select_labels("login", vec![cand(0, "title", "   ")]);
        assert_eq!(out.title, "login");
        assert_eq!(out.subtitle, None);
    }

    #[test]
    fn surviving_values_are_trimmed_for_display() {
        let out = select_labels(
            "login",
            vec![
                cand(0, "title", "  Bank  "),
                cand(3, "username", "\talice\n"),
            ],
        );
        assert_eq!(out.title, "Bank");
        assert_eq!(out.subtitle.as_deref(), Some("username: alice"));
    }

    #[test]
    fn a_typeless_record_with_no_candidates_still_gets_a_title() {
        // `record_type` is "Type (optional)" in the editor, so an empty one is
        // ordinary use — not merely a wiped-handle artefact. An empty title
        // renders as a blank row AND a blank detail-pane heading.
        for record_type in ["", "   ", "\t"] {
            let out = select_labels(record_type, vec![]);
            assert_eq!(out.title, UNTITLED_LABEL);
            assert_eq!(out.subtitle, None);
        }
    }

    #[test]
    fn record_type_fallback_is_trimmed_and_truncated() {
        let out = select_labels("  login  ", vec![]);
        assert_eq!(out.title, "login");

        let long = "t".repeat(MAX_LABEL_CHARS + 50);
        let out = select_labels(&long, vec![]);
        assert_eq!(out.title.chars().count(), MAX_LABEL_CHARS);
    }

    #[test]
    fn title_is_never_empty_for_any_input_combination() {
        // The invariant RecordLabels.title's doc comment claims, over every
        // shape that reaches it: no candidates, blank candidates, blank type.
        for record_type in ["", " ", "login"] {
            for candidates in [
                vec![],
                vec![cand(0, "title", "")],
                vec![cand(0, "title", "  ")],
                vec![cand(0, "title", "Bank")],
            ] {
                let out = select_labels(record_type, candidates);
                assert!(
                    !out.title.is_empty(),
                    "empty title for type {record_type:?}"
                );
            }
        }
    }

    // ---- redacted Debug ----

    #[test]
    fn debug_redacts_both_labels() {
        let labels = select_labels(
            "login",
            vec![cand(0, "title", "Bank"), cand(3, "username", "alice")],
        );
        let rendered = format!("{labels:?}");
        assert!(!rendered.contains("Bank"), "{rendered}");
        assert!(!rendered.contains("alice"), "{rendered}");
    }
}
