//! Which targets the replay walks, how each one's verdicts are compared, and
//! the committed input floors each must clear.
//!
//! Split out of `differential_replay.rs` (#649) because it is the part #641
//! edits: widening the rule-token comparison to another target is a change to
//! one arm of [`Target::comparison`] plus a `rust_decode` arm in
//! [`super::rust_decoder`], and nothing in the tolerance predicate.
//! `every_target_is_classified` stays in the entry file so its test name does
//! not change.
//!
//! A target is an ENUM, not a `&str` (#664). Each property below is an
//! exhaustive `match`, so a new target does not compile until every one of
//! them is decided: its classification, both floors, its crash-only-ness and
//! its Rust decoder. Before #664 they were five tables of names, kept in step
//! by a test, a runtime panic and a harness arm in `agreement::judge`, each of
//! which caught a mistake only after it had been made. The name is a `&str`
//! only at the boundaries that need one: the corpus directory, the Python
//! worker's JSON request and the progress lines ([`Target::as_str`]).

use std::fmt;

/// Declares [`Target`], [`Target::ALL`] and [`Target::as_str`] from ONE row
/// per target, so a variant cannot be missing from the replay list or its
/// name. A macro because Rust cannot otherwise enumerate an enum's variants.
macro_rules! targets {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        /// A differential-replay target: one decoder pair, one corpus
        /// directory name.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Target {
            $($variant),+
        }

        impl Target {
            /// Every target, in replay order.
            pub const ALL: &'static [Target] = &[$(Target::$variant),+];

            /// The name shared with `conformance.py` and the corpus
            /// directories.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Target::$variant => $name),+
                }
            }
        }
    };
}

targets! {
    VaultToml => "vault_toml",
    Record => "record",
    ContactCard => "contact_card",
    BundleFile => "bundle_file",
    ManifestFile => "manifest_file",
    ManifestBody => "manifest_body",
    BlockFile => "block_file",
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a target's reject-vs-reject pairs are judged.
///
/// One enum rather than three lists, so that a target which is blocked yet
/// compared, or tolerated yet loose, cannot be written down (#664). Before,
/// `every_target_is_classified` checked both subset relations by hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comparison {
    /// Compared on WHICH rule each side named; only equal tokens agree.
    Strict,
    /// Compared on WHICH rule, and a phase-dependent token may stand against
    /// a different token and still count as agreement — see
    /// [`Target::comparison`]'s note on the tolerance.
    PhaseDependentTolerance,
    /// Compared on the fact of rejection only.
    Loose,
    /// Compared on the fact of rejection only, although both sides attach a
    /// rule token to every rejection. The string names the issue that says
    /// why (#700): without this variant such a target reds
    /// `differential_replay_full_corpus`.
    Blocked(&'static str),
}

impl Comparison {
    /// Is the target compared on WHICH rule each side named (#634)?
    pub fn is_token_compared(self) -> bool {
        match self {
            Comparison::Strict | Comparison::PhaseDependentTolerance => true,
            Comparison::Loose | Comparison::Blocked(_) => false,
        }
    }
}

impl Target {
    /// How this target's verdicts are compared.
    ///
    /// **Token-compared** ([`Comparison::Strict`] or
    /// [`Comparison::PhaseDependentTolerance`]): reject-vs-reject pairs are
    /// compared on WHICH rule each side named, not merely on the fact that
    /// both rejected (#634).
    ///
    /// Five: `manifest_body` (#634), `block_file` and `record` (#641),
    /// `contact_card` (#641/#691), and `bundle_file` (#641). `block_file`
    /// needed no decoder reordering: both implementations walk the §6.1
    /// layout in the same order. What
    /// changed is what Python's raises carry: #641 split its merged sort/repeat
    /// check and typed its version checks `unsupported_version`. `record`
    /// compares strictly too, since `conformance.py`'s record decoder reports
    /// in `record::decode`'s phase order and `record::decode` walks its bytes
    /// for well-formedness before ciborium. `contact_card` needed a Rust
    /// taxonomy (`CardError::rule_token`, #641), a byte-level well-formedness
    /// walk ahead of `ciborium` in both languages (#641/#691), and the Python
    /// decoder reordered onto `from_canonical_cbor`'s phase order — the same
    /// three-part shape `record` needed one slice earlier. `bundle_file` needed
    /// only `block_file`'s treatment: `BundleFileError::rule_token` and typed
    /// Python raises, the one real divergence being `format_version`, which
    /// Python raised as a plain `ParseError` (`container_malformed`) where Rust
    /// says `unsupported_version`. `vault_toml` still needs its own taxonomy
    /// (#641), so it is [`Comparison::Loose`].
    ///
    /// **Blocked**: `manifest_file` (#640). Both sides name a rule, but not at
    /// one granularity. Rust's header raises `UnsupportedFormatVersion`
    /// (`unsupported_version`) where Python raises the same `ParseError`
    /// (`container_malformed`) it raises for every envelope fault, and because
    /// that variant is shared with the BODY sentinel check no per-variant
    /// token can reconcile the two. The committed corpus holds no
    /// `manifest_file` rejection, so only a fuzzed checkout's runtime corpus
    /// reaches this entry.
    ///
    /// **The tolerance licence is a SPEC SECTION's, not a token's.**
    /// `RuleToken::is_phase_dependent` is derived from `docs/vault-format.md`
    /// §4.2, which admits two manifest-body reader designs that detect §6.2
    /// rules 1-3 and the array sort disciplines at different points. Nothing
    /// gives a §6.1 block-file envelope, a §6.3 record body, or a §6 contact
    /// card that freedom, so on every other compared target only EQUAL tokens
    /// agree (#641). Applied globally, the tolerance would have scored
    /// `array_sort_order` against `repeated_array_value` on `block_file` as
    /// agreement — hiding exactly the Python sort/repeat split #641 adds.
    /// `contact_card` is deliberately [`Comparison::Strict`] for this reason:
    /// there is no §6 analogue for a contact card, so every compared
    /// `contact_card` pair must be strictly equal.
    ///
    /// MEMBERSHIP IS DERIVED, NOT ONLY DECLARED (#700). The `match` below
    /// forces a new target to be classified, but changing `contact_card` (or
    /// any arm) to [`Comparison::Loose`] is still a well-formed edit, and it
    /// used to leave the whole binary green while the strict comparison
    /// stopped. `differential_replay_full_corpus` now reds instead:
    /// [`super::token_coverage::misclassification`] flags a target whose every
    /// reject-vs-reject pair carried a rule token on both sides but which is
    /// neither token-compared nor [`Comparison::Blocked`]. Not a literal-list
    /// assertion, so adding a target does not red until it can be compared.
    pub fn comparison(self) -> Comparison {
        match self {
            Target::VaultToml => Comparison::Loose,
            Target::Record => Comparison::Strict,
            Target::ContactCard => Comparison::Strict,
            Target::BundleFile => Comparison::Strict,
            Target::ManifestFile => Comparison::Blocked("#640"),
            Target::ManifestBody => Comparison::PhaseDependentTolerance,
            Target::BlockFile => Comparison::Strict,
        }
    }

    /// Shorthand for `self.comparison().is_token_compared()`.
    pub fn is_token_compared(self) -> bool {
        self.comparison().is_token_compared()
    }

    /// May a phase-dependent token stand against a different token on this
    /// target and still count as agreement? See [`Target::comparison`].
    pub fn has_phase_dependent_tolerance(self) -> bool {
        self.comparison() == Comparison::PhaseDependentTolerance
    }

    /// Is this target decoded, never re-encoded, on both sides, so that an
    /// accept compares no bytes?
    pub fn is_crash_only(self) -> bool {
        match self {
            Target::VaultToml => true,
            Target::Record
            | Target::ContactCard
            | Target::BundleFile
            | Target::ManifestFile
            | Target::ManifestBody
            | Target::BlockFile => false,
        }
    }

    /// The committed input floor for this target.
    ///
    /// `seen > 0` was not enough, and the gap was specific rather than
    /// theoretical. `corpus_dirs` skips a missing directory silently, and at
    /// #634, when `manifest_body` was the only token-compared target,
    /// `tests/data/diff_regressions/manifest_body/` held one always-present
    /// committed file. So a renamed or emptied `core/fuzz/seeds/manifest_body/`
    /// left the target replaying exactly that one input, itself a TOLERATED
    /// pair, and the test passed having compared nothing. That was the #595
    /// fail-open shape one level up: the mechanism was guarded, the magnitude
    /// was not.
    ///
    /// The figures are the counts committed today, so deleting an input reds
    /// rather than quietly shrinking the corpus. **Only COMMITTED inputs are
    /// counted toward it** — `CorpusDir::committed` makes the split — because a
    /// floor that also counted the gitignored runtime corpus was fail-open on
    /// precisely the machine it protects: with `fuzz/corpus/` holding tens of
    /// thousands of files, a deleted seed still cleared the floor and the
    /// guarantee above held only where `corpus/` was absent (#656 review). It
    /// stays a FLOOR rather than an equality so that adding a seed does not red
    /// until someone updates the figure deliberately. The `match` makes a new
    /// target arrive with one (#664).
    ///
    /// Whether it also floors STRICT token comparisons depends on the target.
    /// Five targets are token-compared — `record`, `manifest_body`,
    /// `block_file`, `contact_card` and `bundle_file` — and the
    /// phase-dependent tolerance applies on `manifest_body` only. On `record`,
    /// `block_file`, `contact_card` and `bundle_file` (#641) every committed
    /// input both sides reject therefore reaches a strict comparison — but
    /// this floor is not that count ([`Target::min_strict_comparisons`] is).
    /// It also counts the committed ACCEPTING bases, which are compared on
    /// re-encoded bytes rather than tokens: 4 of `record`'s 44
    /// (`api_key.cbor`, `login.cbor`, `secure_note.cbor`,
    /// `nesting__256_unknown.bin`, #667), 1 of `block_file`'s 31
    /// (`golden.bin`), 1 of `bundle_file`'s 15 (`golden.bin`, beside 14
    /// single-fault seeds), and 1 of `contact_card`'s 23 (`with_sigs.cbor` —
    /// `pre_sig.cbor` rejects, `MissingField`, so it counts on the strict
    /// side), leaving 40, 30, 14 and 22 strict comparisons today (task 10
    /// raised `contact_card` from 4 to 21, and the #698 review's two
    /// `card_version` range seeds to 23: task 10's 17 generated single-fault
    /// seeds — 21 generated, four moved to a LOCAL parity-order check rather
    /// than committed, since each measurably carries a second,
    /// order-dependent fault crypto-design §6 does not rank against the
    /// well-formedness walk (fix round 1; see
    /// `rule_token_seeds_helpers::contact_card`'s module doc and Section
    /// RTS's `_card_ordering_cases`) — all reaching a strict comparison,
    /// because `contact_card` is [`Comparison::Strict`] rather than
    /// [`Comparison::PhaseDependentTolerance`], which is the whole reason and
    /// is a TARGET-level decision (see [`Target::comparison`]). This said
    /// "since none of the eight tokens `contact_card` produces is
    /// phase-dependent", which is false: `non_canonical_unclassified` IS
    /// phase-dependent and two committed seeds carry it
    /// (`non_canonical_unclassified__trailing_bytes`,
    /// `__non_shortest_created_at`). The conclusion held for a different
    /// reason, and as written it told a reader that giving `contact_card` the
    /// tolerance would be harmless — it would immediately excuse those two
    /// (#698 review). And the floor is taken before any decode, so it holds
    /// that figure only while every `rule_token_seeds` seed still rejects,
    /// which that generator and Section RTS check; this floor does not, but
    /// [`Target::min_strict_comparisons`] does, since a seed that stops
    /// rejecting drops out of the strict count. (The `nesting__` seeds are
    /// labelled too, and `nesting__256_unknown` ACCEPTS; `nesting_depth_seeds`
    /// and Section NDL check those.) On `manifest_body` the gap is wider:
    /// `tokens_agree` there lets a re-encode-visible token on either side
    /// stand against most other manifest rules, so a change on the Rust raise
    /// side could route more of that corpus onto tolerated pairs and shrink
    /// the real comparison toward zero with this floor, the tolerance breadth
    /// assertion and the negative control all green.
    /// [`Target::min_strict_comparisons`] floors that number (#658).
    pub fn min_corpus_inputs(self) -> usize {
        match self {
            Target::VaultToml => 9,
            Target::Record => 44,
            Target::ContactCard => 23,
            Target::BundleFile => 15,
            Target::ManifestFile => 1,
            Target::ManifestBody => 70,
            Target::BlockFile => 31,
        }
    }

    /// The committed STRICT token comparisons this target must make (#658).
    ///
    /// A strict comparison is one `token_coverage::counts_toward_strict_floor`
    /// counts: a pair `is_strict_comparison` accepts (both sides rejected with
    /// a token and neither token carries the tolerance licence), or a
    /// label-bound seed both sides rejected naming its bound token (#721).
    /// Either way agreement is decided by token equality alone.
    /// [`Target::min_corpus_inputs`] cannot see the corpus being routed onto
    /// tolerated pairs, since every input is still replayed and still agrees;
    /// this can. The figures are what the committed corpus makes today, read
    /// off each target's finish line, so moving one input on either side onto
    /// a phase-dependent token reds. A floor, not an equality, for the reason
    /// [`Target::min_corpus_inputs`] gives. A target that is not
    /// token-compared makes none: `every_target_is_classified` holds its
    /// figure at 0, and every compared target's above 0.
    /// `manifest_body` rose 26 -> 43 with #721: its 17 single-fault seeds whose
    /// token is re-encode-visible are bound by label to that token
    /// (`seed_binding`), so they are compared on equality too. It rose 43 -> 44
    /// with #723's `toplevel__integer.bin`, a non-map body both sides reject as
    /// `wrong_type`. It rose 44 -> 51 with #623's seven label-bound
    /// `arraysort__*_tail` seeds, and 51 -> 52 with #624's label-bound
    /// `keyorder__payload_byte`.
    pub fn min_strict_comparisons(self) -> usize {
        match self {
            Target::VaultToml => 0,
            Target::Record => 40,
            Target::ContactCard => 22,
            Target::BundleFile => 14,
            Target::ManifestFile => 0,
            Target::ManifestBody => 52,
            Target::BlockFile => 30,
        }
    }
}
