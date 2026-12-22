//! Which targets the replay walks, which of them are token-compared, and the
//! committed input floor each must clear.
//!
//! Split out of `differential_replay.rs` (#649) because it is the part #641
//! edits: widening the rule-token comparison to another target is a move
//! between the two classification lists below plus a `rust_decode` arm in
//! [`super::rust_decoder`], and nothing in the tolerance predicate.
//! `every_target_is_classified` stays in the entry file so its test name does
//! not change.

pub const TARGETS: &[&str] = &[
    "vault_toml",
    "record",
    "contact_card",
    "bundle_file",
    "manifest_file",
    "manifest_body",
    "block_file",
];

/// Targets whose reject-vs-reject pairs are compared on WHICH rule each side
/// named, not merely on the fact that both rejected (#634).
///
/// Five: `manifest_body` (#634), `block_file` and `record` (#641),
/// `contact_card` (#641/#691), and `bundle_file` (#641). `block_file` needed no decoder reordering:
/// both implementations walk the §6.1 layout in the same order. What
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
/// (#641); `manifest_file` is
/// blocked for a different, measured reason (#640) —
/// Rust's header raises `UnsupportedFormatVersion` where Python raises the
/// same `ParseError` it raises for every envelope fault, and because that
/// variant is shared with the BODY sentinel check no per-variant token can
/// reconcile the two.
///
/// `contact_card` is deliberately NOT in [`PHASE_DEPENDENT_TOLERANCE_TARGETS`]:
/// that licence is `docs/vault-format.md` §4.2's, admitting two reader
/// designs for the MANIFEST BODY specifically. There is no §6 analogue for a
/// contact card, so every compared `contact_card` pair must be strictly
/// equal.
///
/// MEMBERSHIP IS DERIVED, NOT ONLY DECLARED (#700). `every_target_is_classified`
/// checks only that the two lists PARTITION `TARGETS`, so moving `contact_card`
/// (or any row) into [`NOT_TOKEN_COMPARED_TARGETS`] used to be a well-formed
/// edit that left the whole binary green while the strict comparison stopped.
/// `differential_replay_full_corpus` now reds instead:
/// [`super::token_coverage::misclassification`] flags a target whose every
/// reject-vs-reject pair carried a rule token on both sides but which is
/// neither listed here nor in [`TOKEN_COMPARISON_BLOCKED`]. Not a literal-list
/// assertion, so adding a target does not red until it can be compared.
pub const TOKEN_COMPARED_TARGETS: &[&str] = &[
    "record",
    "manifest_body",
    "block_file",
    "contact_card",
    "bundle_file",
];

/// The rest, listed explicitly rather than by omission.
///
/// `every_target_is_classified` requires this list and the one above to
/// partition `TARGETS` exactly, so a new target cannot default silently into
/// the loose behaviour — the fail-open shape #595 found in
/// `differential_replay.rs`'s own corpus discovery. `agreement::judge` reads
/// it too, and reports a target in neither list as a harness failure.
pub const NOT_TOKEN_COMPARED_TARGETS: &[&str] = &["vault_toml", "manifest_file"];

/// Targets that are NOT compared although both sides attach a rule token to
/// every rejection, each with the issue that says why. Without an entry here
/// such a target reds `differential_replay_full_corpus` (#700); a subset of
/// [`NOT_TOKEN_COMPARED_TARGETS`], which `every_target_is_classified` checks.
///
/// `manifest_file` (#640): both sides name a rule, but not at one granularity.
/// Rust says `unsupported_version` for a header fault where Python says
/// `container_malformed`, and the shared variant means no per-variant token
/// reconciles the two. The committed corpus holds no `manifest_file`
/// rejection, so only a fuzzed checkout's runtime corpus reaches this entry.
pub const TOKEN_COMPARISON_BLOCKED: &[(&str, &str)] = &[("manifest_file", "#640")];

/// The compared targets on which a phase-dependent token may stand against a
/// different token and still count as agreement.
///
/// **The licence is a SPEC SECTION's, not a token's.** `RuleToken::is_phase_dependent`
/// is derived from `docs/vault-format.md` §4.2, which admits two manifest-body
/// reader designs that detect §6.2 rules 1-3 and the array sort disciplines at
/// different points. Nothing gives a §6.1 block-file envelope, a §6.3 record
/// body, or a §6 contact card that freedom, so on every other compared target
/// only EQUAL tokens agree (#641). Applied globally, the tolerance would
/// have scored `array_sort_order` against `repeated_array_value` on
/// `block_file` as agreement — hiding exactly the Python sort/repeat split
/// #641 adds.
///
/// Must be a subset of [`TOKEN_COMPARED_TARGETS`]; `every_target_is_classified`
/// checks it.
pub const PHASE_DEPENDENT_TOLERANCE_TARGETS: &[&str] = &["manifest_body"];

/// The committed input floor for each target.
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
/// until someone updates the table deliberately.
/// `every_target_is_classified` requires this table to cover `TARGETS`
/// exactly, so a new target cannot arrive without one.
///
/// Whether it also floors STRICT token comparisons depends on the target.
/// Five targets are token-compared — `record`, `manifest_body`, `block_file`,
/// `contact_card` and `bundle_file` — and the phase-dependent tolerance
/// applies on [`PHASE_DEPENDENT_TOLERANCE_TARGETS`] (`manifest_body`) only. On
/// `record`, `block_file`, `contact_card` and `bundle_file` (#641) every
/// committed input both sides
/// reject therefore reaches a strict comparison — but this floor is not that
/// count ([`MIN_STRICT_COMPARISONS`] is). It also counts the committed ACCEPTING bases, which are compared
/// on re-encoded bytes rather than tokens: 4 of `record`'s 44
/// (`api_key.cbor`, `login.cbor`, `secure_note.cbor`,
/// `nesting__256_unknown.bin`, #667), 1 of `block_file`'s 31 (`golden.bin`),
/// 1 of `bundle_file`'s 15 (`golden.bin`, beside 14 single-fault seeds),
/// and 1 of `contact_card`'s 23 (`with_sigs.cbor` — `pre_sig.cbor` rejects,
/// `MissingField`, so it counts on the strict side), leaving 40, 30, 14 and 22
/// strict comparisons today (task 10 raised `contact_card` from 4 to 21, and
/// the #698 review's two `card_version` range seeds to 23: task 10's 17
/// generated single-fault seeds — 21 generated, four moved to a LOCAL
/// parity-order check rather than committed, since each measurably carries a
/// second, order-dependent fault crypto-design §6 does not rank against the
/// well-formedness walk (fix round 1; see
/// `rule_token_seeds_helpers::contact_card`'s module doc and Section RTS's
/// `_card_ordering_cases`) — all reaching a strict comparison, because
/// `contact_card` is absent from `PHASE_DEPENDENT_TOLERANCE_TARGETS`, which
/// is the whole reason and is a TARGET-level decision (see this file's
/// `PHASE_DEPENDENT_TOLERANCE_TARGETS` doc above). This said "since none of
/// the eight tokens `contact_card` produces is phase-dependent", which is
/// false: `non_canonical_unclassified` IS phase-dependent and two committed
/// seeds carry it (`non_canonical_unclassified__trailing_bytes`,
/// `__non_shortest_created_at`). The conclusion held for a different reason,
/// and as written it told a reader that adding `contact_card` to the
/// tolerance list would be harmless — it would immediately excuse those two
/// (#698 review). And the floor
/// is taken before any decode, so it holds that figure only while every
/// `rule_token_seeds` seed still rejects, which that generator and Section
/// RTS check; this floor does not, but [`MIN_STRICT_COMPARISONS`] does, since
/// a seed that stops rejecting drops out of the strict count. (The `nesting__` seeds are labelled
/// too, and `nesting__256_unknown` ACCEPTS; `nesting_depth_seeds` and
/// Section NDL check those.) On `manifest_body` the gap is wider:
/// `tokens_agree` there lets a re-encode-visible token on either side stand
/// against most other manifest rules, so a change on the Rust
/// raise side could route more of that corpus onto tolerated pairs and shrink
/// the real comparison toward zero with this floor, the tolerance breadth
/// assertion and the negative control all green. [`MIN_STRICT_COMPARISONS`]
/// floors that number (#658).
pub const MIN_CORPUS_INPUTS: &[(&str, usize)] = &[
    ("vault_toml", 9),
    ("record", 44),
    ("contact_card", 23),
    ("bundle_file", 15),
    ("manifest_file", 1),
    ("manifest_body", 70),
    ("block_file", 31),
];

/// The committed STRICT token comparisons each target must make (#658).
///
/// A strict comparison is one `token_coverage::counts_toward_strict_floor`
/// counts: a pair `is_strict_comparison` accepts (both sides rejected with a
/// token and neither token carries the tolerance licence), or a label-bound
/// seed both sides rejected naming its bound token (#721). Either way agreement
/// is decided by token equality alone. [`MIN_CORPUS_INPUTS`] cannot see the corpus being routed onto
/// tolerated pairs, since every input is still replayed and still agrees; this
/// can. The figures are what the committed corpus makes today, read off each
/// target's finish line, so moving one input on either side onto a phase-dependent token reds.
/// A floor, not an equality, for the reason [`MIN_CORPUS_INPUTS`] gives.
/// A target that is not token-compared makes none: `every_target_is_classified`
/// holds its entry at 0, and every compared target's above 0.
/// `manifest_body` rose 26 -> 43 with #721: its 17 single-fault seeds whose
/// token is re-encode-visible are bound by label to that token
/// (`seed_binding`), so they are compared on equality too. It rose 43 -> 44
/// with #723's `toplevel__integer.bin`, a non-map body both sides reject as
/// `wrong_type`. It rose 44 -> 51 with #623's seven label-bound
/// `arraysort__*_tail` seeds, and 51 -> 52 with #624's label-bound
/// `keyorder__payload_byte`.
pub const MIN_STRICT_COMPARISONS: &[(&str, usize)] = &[
    ("vault_toml", 0),
    ("record", 40),
    ("contact_card", 22),
    ("bundle_file", 14),
    ("manifest_file", 0),
    ("manifest_body", 52),
    ("block_file", 30),
];

pub fn min_strict_comparisons(target: &str) -> usize {
    MIN_STRICT_COMPARISONS
        .iter()
        .find(|(t, _)| *t == target)
        .map(|(_, n)| *n)
        .unwrap_or_else(|| panic!("target {target} has no MIN_STRICT_COMPARISONS entry"))
}

pub fn min_inputs(target: &str) -> usize {
    MIN_CORPUS_INPUTS
        .iter()
        .find(|(t, _)| *t == target)
        .map(|(_, n)| *n)
        .unwrap_or_else(|| panic!("target {target} has no MIN_CORPUS_INPUTS entry"))
}
