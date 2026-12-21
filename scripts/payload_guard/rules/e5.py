r"""Rule E5 (#486): the binding wrappers may not author error strings.

Rule E3 gates GATED-FIELD INITIALIZERS. The binding wrappers' platform sink
is not one:

    FfiVaultError::NotAuthor { expected_fingerprint_hex, got_fingerprint_hex }
        => VaultNotAuthor::new_err(format!("expected={expected_fingerprint_hex}, ...")),

That is a function ARGUMENT. No extension of E3's initializer model reaches
it, and modelling "which function arguments become platform errors" is the
dataflow problem #488 was reframed to avoid.

So gate the SOURCE instead of the sink: `format!` — the only construct in
these crates that COMPOSES a new string from runtime parts — is confined to
each crate's sanctioned `detail.rs`. Same move `SecretaryLog` makes for
logcat (#472), `diagnosticDetail` for `privacy: .public` (#467) and
`error/detail.rs` for the bridge (#480): do not police call sites, make the
unsafe call unrepresentable and review the one file that defines what safe
means.

WHY THE BRIDGE IS EXCLUDED. The asymmetry is empirical. In the wrapper
crates 100% of production `format!` is error-bound, so confinement costs
nothing (census: `docs/superpowers/sdd/2026-08-08-486-guard-residual-
closeout/task-11-report.md`, `.to_string()` census in this rule's own
commit — every receiver in an error-mapping path is an already-scanned
bridge error type, `e: &FfiVaultError`/`&FfiUnlockError` and friends). In
the bridge it is not: the majority of its 24 `format!` sites build
FILENAMES — `format!("{}.cbor.enc", ...)`, `format!("{}.card", ...)` in
`record/`, `contacts/` (x5), `trash/`, `share/`, `sync/` — a legitimate,
non-error use. Confining `format!` there would buy one rule at the price of
~9 allowlist entries for path building, diluting exactly the signal the
allowlist's highest-weight sections exist to carry. The bridge's error
strings are already gated at their initializers by E3.

SCOPE: `format!` ONLY (with its own spellings — `format_args!` and a rename,
below) — and that scope is a CENSUS FINDING, not a claim that
`format!` is the only construct CAPABLE of composing a runtime string from
several parts. It is not: `String::push_str`, `write!`/`writeln!` into a
`String` buffer, the `+` operator on an owned `String`, and `.join()` on a
`Vec<&str>`/`Vec<String>` can all do the same thing, and NONE of them is a
site this rule inspects. A future producer using any of them to build a
gated-field argument would pass silently. The earlier draft of this
docstring justified the scope with "`format!` COMPOSES ...; `.to_string()`
only ever RENDERS ..." — true as a comparison of exactly those two
constructs, but reviewed language that reads as a dichotomy between "can
combine" and "can only render" wrongly implies every OTHER combining
construct is covered by the same argument. It is not; the four named above
are covered by nothing but this census, re-run and quoted here (2026-08-09).

Two further evasions were found in #496's review and are NOT
`format!`-alternatives but `format!` ITSELF, spelled so the matcher missed
it. Both compiled and scanned with zero findings; neither had a live
producer. #499 closed both (controls WP13-WP15, WN5):

    use std::format as fmt2;                       // macro RENAME
    ... fmt2!("{e}")
    std::fmt::format(format_args!("{e}"))          // what format! expands to

`format_args!` is now matched exactly like `format!`, with the same
detail-module confinement. A rename cannot be matched at its call sites —
`fmt2!` carries no spelling a text matcher knows, the same blind spot rule
E4 discloses for `use detail::GatedDetail as GD;` — so the RENAME ITSELF
(`format as` / `format_args as`) is the finding, in every file of the root
INCLUDING the sanctioned detail module: a `pub(crate) use std::format_args
as fa;` there would re-export the macro crate-wide under a name no call
site reveals. The same re-export works WITHOUT a rename — `macro_rules! fa
{ (..) => { format_args!(..) } }` in detail.rs plus `pub(crate) use fa;` —
so the detail module may not define a `macro_rules!` at all (WP16, from the
#499 review). Census at #499: zero hits of either spelling and zero
`macro_rules!` in both wrapper crates, so no allowlist entry was needed.
What stays open is a macro
produced by ANOTHER macro (below) and a rename through an intermediate
path the matcher does not spell, e.g. a crate that re-exports `format`
under another name and is then imported plainly — no such crate is a
dependency of either wrapper today.

    $ grep -rnE "push_str|write!\s*\(|\.join\s*\(|String::from\s*\(" \
        ffi/secretary-ffi-py/src ffi/secretary-ffi-uniffi/src
    ffi/secretary-ffi-py/src/save.rs:47: ... SecretString::from(s) ...
    ffi/secretary-ffi-py/src/detail.rs:17: //! ... (`push_str`, `write!`/`writeln!`, `+` on an owned
    ffi/secretary-ffi-py/src/detail.rs:18: //! `String` and `.join()` ...
    ffi/secretary-ffi-uniffi/src/namespace/record_edit.rs:33: ... SecretString::from(text) ...
    ffi/secretary-ffi-uniffi/src/namespace/sync.rs:181: ... core_test_data_dir().join("golden_vault_001") ...
    ffi/secretary-ffi-uniffi/src/namespace/block_crud.rs:162: ... core_test_data_dir().join("golden_vault_001") ...
    ffi/secretary-ffi-uniffi/src/namespace/mod.rs:750: ... SecretString::from(text) ...
    ffi/secretary-ffi-uniffi/src/namespace/mod.rs:967: ... core_test_data_dir().join("golden_vault_001") ...
    ffi/secretary-ffi-uniffi/src/namespace/mod.rs:991: ... core_test_data_dir().join("golden_vault_001") ...

NINE hits, zero live composition sites. (This block said SEVEN, with three
stale `namespace/mod.rs` line numbers and the two `ffi-py/detail.rs` hits
absent, until the #500 final whole-branch review re-ran the grep. The
SUBSTANCE — zero live composition sites — is unchanged; only the transcript
was stale, and it is quoted here precisely so a re-reviewer can reproduce
it.) Three `String::from\s*\(` hits are the pattern matching as a SUBSTRING
of `SecretString::from(` (not a bare `String::from` call). Four `.join(`
hits are all
`secretary_test_utils::core_test_data_dir().join(...)` — `std::path::Path::join`,
not a `str`/`String` `.join()`, and every one of the four call sites sits
inside a `#[cfg(test)]` module (`sync_commit_decisions_bad_manifest_hash_len_is_sync_failed`,
`open_writable_vault`, `read_block_wrong_length_returns_invalid_argument`,
`write_settings_out_of_range_returns_invalid_argument`). The remaining two
are `ffi-py/src/detail.rs`'s own DOC COMMENT naming these very constructs —
the census matching its own prose, which is noise rather than a site.
`push_str` and
`write!`/`writeln!` do not appear at all. The `+` string-concatenation
operator is not census-able by a simple grep (indistinguishable from
arithmetic `+` without a real parser) and is named here on its construction
merits alone, not a census claim — it is exactly as capable of combining
runtime `String` values as `format!` is.

Separately, `.to_string()` — which by itself only ever RENDERS one value and
cannot combine several — IS additionally censused across every production
(non-`#[cfg(test)]`) receiver in both wrapper crates (`.superpowers/sdd/2026-08-08-486-guard-
residual-closeout/task-11-report.md`); the receiver is always one of exactly
two shapes, neither of which can carry runtime secret content: (1) an
already-gated bridge error type's `Display` — `e: &FfiVaultError` /
`&FfiUnlockError` in ffi-py's `errors.rs`, whose payloads rules E1-E3
already gate at their bridge construction sites; or (2) a compile-time
STRING LITERAL, rendered through `.to_string()` either directly or via a
`&str` closure/function parameter every call site instantiates with a
literal (ffi-py's `sync.rs::outcome_from_bridge`; every
`"folder path contained invalid UTF-8".to_string()` /
`"source_block_uuid and target_block_uuid must differ".to_string()` site in
ffi-uniffi's `namespace/`). Shape (2) is the same "string literal, optionally
`.to_string()`" acceptance rule E3's own arm 1 already grants a gated field —
a literal is a compile-time constant, not a runtime composition, regardless
of how many hops of `.to_string()` it passes through. If that census ever
stops holding — a `.to_string()` receiver appears that is neither an
already-gated error type nor a literal — this rule widens to cover it. The
same is true, and re-verification is equally required, for `push_str` /
`write!` / `writeln!` / `+` / `.join()`: if any of them ever gains a live
production site in either wrapper crate, this rule does NOT catch it until
someone widens it.

DETECTION runs on the DISCOVERY view (comments and string CONTENTS blanked),
so a `format!` written inside a string literal or a comment is not a site.
Like every rule here it reads TEXT: a `format!` produced by another macro is
invisible.
"""
from __future__ import annotations

import re

from payload_guard.discovery import _inside, discovery_cfg_test_spans_strict
from payload_guard.lexer import discovery_view, strip_comments
from payload_guard.types import Finding

# `format_args!` is what `format!` expands to (#499), so it is the same site.
FORMAT_MACRO_RE = re.compile(r"\b(format(?:_args)?)\s*!\s*[\(\[\{]")
# A rename hides every later call site (`fmt2!(..)`), so the IMPORT is the
# finding (#499). Matched as `<name> as` anywhere, not only inside a `use`:
# over-matching here is fail-closed.
FORMAT_RENAME_RE = re.compile(r"\bformat(?:_args)?\s+as\b")
MACRO_RULES_RE = re.compile(r"\bmacro_rules\s*!")


def scan_wrapper_format_confinement(
    path_label: str, raw: str, detail_module_rel: str | None
) -> list[Finding]:
    """Every `format!` / `format_args!` outside this root's sanctioned detail
    module, and every rename of either macro in ANY file of the root."""
    in_detail_module = bool(
        detail_module_rel and path_label.replace("\\", "/") == detail_module_rel
    )
    depth_view = discovery_view(raw)
    src = strip_comments(raw)
    # STRICT: a skip here means the `format!` is not scanned (#496).
    excluded = discovery_cfg_test_spans_strict(raw)

    def finding(at: int, variant: str, field: str, why: str) -> Finding:
        line_start = src.rfind("\n", 0, at) + 1
        line_end = src.find("\n", at)
        line_end = len(src) if line_end == -1 else line_end
        return Finding(
            path=path_label,
            line=src.count("\n", 0, at) + 1,
            source_line=" ".join(src[line_start:line_end].split()),
            variant=variant,
            field=field,
            field_type=why,
            rule="E5",
        )

    findings: list[Finding] = []
    # The rename check has NO detail-module exemption: a rename there
    # re-exports the macro crate-wide under a name no call site reveals.
    for m in FORMAT_RENAME_RE.finditer(depth_view):
        if not _inside(m.start(), excluded):
            findings.append(
                finding(
                    m.start(),
                    "<format! renamed>",
                    "format as",
                    "a renamed macro hides its call sites from this rule; "
                    "spell it `format!`",
                )
            )
    if in_detail_module:
        # A macro defined here would carry the exemption to its every caller
        # (`pub(crate) use fa;`) — WP15's re-export without the word `as`.
        for m in MACRO_RULES_RE.finditer(depth_view):
            if not _inside(m.start(), excluded):
                findings.append(
                    finding(
                        m.start(),
                        "<macro in detail module>",
                        "macro_rules!",
                        "a macro here exports the detail-module exemption "
                        "to its callers; write a function instead",
                    )
                )
        return findings
    for m in FORMAT_MACRO_RE.finditer(depth_view):
        if not _inside(m.start(), excluded):
            findings.append(
                finding(
                    m.start(),
                    "<format! outside detail.rs>",
                    f"{m.group(1)}!",
                    f"outside the sanctioned detail module; must be built "
                    f"in {detail_module_rel}",
                )
            )
    return findings
