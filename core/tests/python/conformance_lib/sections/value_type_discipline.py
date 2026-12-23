"""Section VT -- every measured value-type acceptance divergence is closed,
and each case's control proves the decoder discriminates (#669).

WHAT THIS PINS.  `conformance.py` exists to prove `docs/` alone is sufficient
to build a conformant reader.  Where it ACCEPTS a body the Rust decoder
rejects, that claim is false in the quietest possible way: a clean-room
implementer following it builds a reader that is wrong, and the differential
replay cannot tell them, because no corpus input reaches the position.

A systematic sweep -- 439 bodies, each one substitution from a committed
accepting base, both decoders run and compared -- found 16 such divergences
across 10 positions, every one Python-accepts / Rust-rejects, behind two
mechanisms:

  M1  `isinstance(x, int)` with no bool exclusion.  Eight of the 16, on
      `contact_card` and `vault_toml`.  See `codec/integer_rules.py`.

  M2  the type check was never written.  `TrashEntry`'s two `Option` fields
      -- `fingerprint` and `purged_at_ms` -- were validated by nothing, so
      they accepted ANY CBOR value, on `manifest_body`, a target that is
      token-compared and replayed in CI.  Eight of the 16, four substitutions
      each.

`record` swept clean (52 bodies, 0 divergences), which is the negative
control for the method and for #641's record work.

WHY A CONTROL PER CASE (check 2).  A rejection case proves only that
SOMETHING was rejected.  A decoder that rejects the base body too satisfies
all 16 rows, and this section would report PASS on a verifier that accepts
nothing at all.  Each case therefore also replays its base body and requires
ACCEPT, so the fixture's discrimination is demonstrated by the decoder rather
than asserted by its table -- the arrangement Section DET's per-case
ambiguity control has for required keys.

WHY SOME ROWS CARRY A TOKEN AND SOME DO NOT.  `manifest_body` is
token-compared, so its rows require the exact rule Rust names -- measured
against `manifest/token.rs`: `WrongType` and `InvalidByteLength` both map to
`wrong_type`, `IntegerOutOfRange` to `integer_out_of_range`.  `contact_card`
is token-compared too since #641/#691 (`CardError::WrongType` maps to
`wrong_type`).  `vault_toml` has no token taxonomy yet (#641), so its rows
require a verdict and nothing finer.  A row must not pin a distinction its
target cannot make.

WHY `codec/trash_entry.py` IS CHECKED DIFFERENTLY.  It carries the same M1
defect at two positions, but it is a STANDALONE decoder -- Section PRG and
the required-key probe are its only callers, and the manifest replay path
goes through `codec/manifest_decode.py` instead.  No replay target reaches
it, so no committed seed can pin it and `replay_bytes` cannot see it.  Its
two positions are exercised by calling the decoder directly, in
`_trash_entry_issues`.

The structural half of this section -- the rules that stop either mechanism
recurring silently -- lives in `value_type_structure.py`, split out so each
rule and its LIMITS block sit in one file and cannot drift from a summary.
Check 4b lives in `value_type_dispatch.py`, the case table and its plants in
`value_type_cases.py`, and checks 2b/2c in `value_type_trash_entry.py`, all
split out to keep each file under the 500-line threshold (#683).
"""

from __future__ import annotations

from typing import Callable, NamedTuple

from conformance_lib import fixtures
from conformance_lib.codec.manifest_encode import ENCODER_REFUSAL_PREFIX
from conformance_lib.diff_replay import replay_bytes
from conformance_lib.sections.value_type_cases import (
    _CARD_BASE,
    _MANIFEST_BASE,
    DIVERGENCE_CASES,
    EXPECTED_CASE_COUNT,
    _card_base,
    _cbor_sub,
    _toml_base_text,
    _toml_sub,
)
from conformance_lib.sections.value_type_dispatch import dispatch_totality_issues
from conformance_lib.sections.value_type_structure import (
    EXPECTED_OPTIONAL_KEY_COUNT,
    KEY_SET_PAIRS,
    MIN_SCANNED_CODEC_MODULES,
    optional_key_issues,
    sanctioned_module_issues,
    scan_floor_issues,
    scanned_module_count,
)
from conformance_lib.sections.value_type_trash_entry import (
    TRASH_ENTRY_DIRECT_KEYS,
    _trash_entry_issues,
    _trash_entry_shareable_tag_issues,
)

#: What a body-builder can raise: ANY exception. An escape here ends VT at a
#: bare `FAIL: ... (raised ...)` (#682; it used to skip every later section)
#: and loses every later case's verdict. The guard used to be
#: `(OSError, ValueError)` while `_manifest_base` indexes `root["trash"][0]`
#: and `_cbor_sub` walks a path -- `KeyError`/`IndexError`/`TypeError` all
#: escaped, and so did `cbor2.CBORDecodeEOF`, which is an `EOFError` rather
#: than a `ValueError` (#679 review). Enumerating the classes is a denylist and
#: would drift again; a builder that fails is ALWAYS a harness problem, never a
#: verdict, so every class is reported as an issue naming itself.
_BODY_BUILD_ERRORS = Exception


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def _plant_integrity_issues() -> list[str]:
    """Checks 1a/1b -- the plants are canonical and mutually distinct.

    Both are assertions the RUST half already makes
    (`the_cbor_round_trip_is_an_identity_on_every_base` and
    `assert_each_target_plants_distinct_bytes`) and the Python half only
    claimed in a docstring.

    1a  `cbor2.dumps(loads(base), canonical=True)` must reproduce each
        committed base byte for byte. Without it a re-encode that stopped
        being canonical would silently convert the token-less rows into
        canonicality tests -- they assert a rejection, and a non-canonical
        body is rejected.
    1b  no two rows may plant the same bytes. `EXPECTED_CASE_COUNT` counts
        ROWS, and `substitution` is free text used only in a label, so four
        rows collapsing onto two bodies still printed "16 divergences"
        (measured, #679 review).
    """
    import cbor2

    issues: list[str] = []

    for label, raw in (
        ("contact_card/" + _CARD_BASE, _card_base()),
        ("manifest_body/" + _MANIFEST_BASE,
         (fixtures.fuzz_seed_dir("manifest_body") / _MANIFEST_BASE).read_bytes()),
    ):
        if cbor2.dumps(cbor2.loads(raw), canonical=True) != raw:
            issues.append(
                f"{label}: cbor2's canonical re-encode is not byte-identical to the "
                f"committed base, so a case body differs from its base at more than "
                f"the planted position"
            )

    bodies: dict[bytes, str] = {}
    for case in DIVERGENCE_CASES:
        try:
            body = case.plant()
        except _BODY_BUILD_ERRORS:
            continue  # Reported by check 1.
        if body in bodies:
            issues.append(
                f"{case.label()} plants the same bytes as {bodies[body]}; two rows "
                f"claiming different substitutions test one body"
            )
            continue
        bodies[body] = case.label()
    return issues


def _wire_issues() -> tuple[list[str], int]:
    """Check 1c -- `wire/`'s integer positions reject a bool too.

    `wire/` parses to INSPECT the committed golden vault and enforces no
    acceptance set, so it has no Rust counterpart to diverge from and check 3
    deliberately does not scan it. But it carried both of #669's mechanisms --
    `wire/vault_toml.py` had six M1 positions and `wire/card.py` a bare
    `card_version != 1` (M1) plus NO check at all on `created_at` (M2) -- and
    fixing them left nothing to stop the fix being reverted: the only callers
    parse the VALID golden vault, so the whole hunk could be undone with the
    suite green. For a `!= 1` spelling, where `True != 1` is `False`, that is
    the quietest possible revert.
    """
    import cbor2

    from conformance_lib.cursor import ParseError
    from conformance_lib.wire.card import parse_and_verify_card
    from conformance_lib.wire.vault_toml import parse_vault_toml

    issues: list[str] = []
    checked = 0

    toml_base = _toml_base_text()
    try:
        parse_vault_toml(toml_base)
    except Exception as exc:  # noqa: BLE001
        issues.append(f"wire control: the base vault.toml must parse, got {exc!r}")

    def _expect_named_rejection(label: str, key: str, build, why: str) -> None:
        """Reject, AND for this position -- not for some other reason.

        The card arm needs this and does not merely benefit from it. Planting a
        bool changes the signed bytes, so `parse_and_verify_card` rejects the
        body at its hybrid self-signature check whatever the type check does:
        the first version of this helper asserted only `ParseError` and passed
        with `wire/card.py`'s fix fully reverted (measured). A rejection that
        does not name the position is the SIGNATURE answering for the type
        check -- the #600/#608 backstop direction, one layer down.
        """
        try:
            build()
        except ParseError as exc:
            if key not in str(exc):
                issues.append(
                    f"{label} {key} := true: rejected, but not for {key!r} -- "
                    f"{exc}. Something else is answering for the type check"
                )
            return
        except Exception as exc:  # noqa: BLE001
            issues.append(
                f"{label} {key} := true: raised {type(exc).__name__}, not ParseError: {exc}"
            )
            return
        issues.append(f"{label} {key} := true: must be REJECTED; {why}")

    for key in ("format_version", "suite_id", "created_at_ms",
                "memory_kib", "iterations", "parallelism"):
        checked += 1
        _expect_named_rejection(
            "wire/vault_toml", key,
            lambda k=key: parse_vault_toml(_toml_sub(toml_base, k, "true").decode()),
            "a TOML bool is not an integer and `unlock/vault_toml.rs`'s "
            "`as_integer` returns None for it",
        )

    card_base = _card_base()
    for key in ("card_version", "created_at"):
        checked += 1
        _expect_named_rejection(
            "wire/card", key,
            lambda k=key: parse_and_verify_card(_cbor_sub(card_base, (k,), True)),
            "`identity/card/decode.rs`'s `take_u8`/`take_u64` match "
            "`Value::Integer` alone",
        )
    return issues, checked


def _rejection_issues() -> list[str]:
    """Check 1 -- every measured divergence is now REJECTED, with the rule
    Rust names where the target is token-compared."""
    issues: list[str] = []
    for case in DIVERGENCE_CASES:
        try:
            body = case.plant()
        except _BODY_BUILD_ERRORS as exc:
            # An issue, not a raise: a raise here would end the section at
            # `FAIL: ... (raised ...)` (#682) and lose every later case's
            # verdict.
            issues.append(f"{case.label()}: cannot build the body: {type(exc).__name__}: {exc}")
            continue
        verdict = replay_bytes(case.target, body).verdict
        if verdict.get("status") != "reject":
            issues.append(
                f"{case.label()}: must be REJECTED, got {verdict.get('status')} "
                f"-- Rust rejects this body, so accepting it is an acceptance divergence"
            )
            continue
        detail = str(verdict.get("detail") or "")
        if case.token is not None:
            if verdict.get("rule") != case.token:
                issues.append(
                    f"{case.label()}: must report {case.token!r}, got {verdict.get('rule')!r} "
                    f"({verdict.get('error_class')}: {verdict.get('detail')})"
                )
        elif verdict.get("rule") is not None:
            # A token-less row whose decoder DOES name a rule means the target
            # has a taxonomy and `value_type_cases.TOKEN_COMPARED_TARGETS` is stale -- how
            # the card rows pinned no token from #698 to #700. Derived, not declared.
            issues.append(
                f"{case.label()}: pins no token, but the decoder names "
                f"{verdict.get('rule')!r} -- add {case.target!r} to "
                f"TOKEN_COMPARED_TARGETS and pin the token"
            )
            continue
        # EVERY row, tokened or not. On a token-less target "rejected" was once
        # the whole assertion, and a rejection for an UNRELATED reason
        # satisfied it: eight of the sixteen rows passed on a tree carrying
        # #669's defect in full, once the planted body was made to reject some
        # other way (measured, #679 review). A token does not close that
        # either -- `wrong_type` covers nearly every field fault on the card
        # (#715 review). Require the rejection to name the position it is about.
        if case.key() not in detail:
            issues.append(
                f"{case.label()}: rejected, but the reason does not name "
                f"{case.key()!r} -- {verdict.get('error_class')}: {detail!r}. "
                f"A rejection for an unrelated reason is not evidence for this row"
            )
        # And it must be the READER's rejection, not an encoder refusal
        # answering for it (#600/#608's backstop direction).
        if detail.startswith(ENCODER_REFUSAL_PREFIX):
            issues.append(
                f"{case.label()}: answered by the ENCODER ({detail!r}); check 1 "
                f"asserts the DECODER rejects this body"
            )
    return issues


def _control_issues() -> tuple[list[str], int]:
    """Check 2 -- each case's position, restored to its base value, ACCEPTS.

    Without this a row proves only that something was rejected, and a decoder
    that rejects the base body satisfies all 16.

    Returns the number of control bodies it actually replayed, which is what
    `PASS 2` prints. That line used to count distinct positions in the
    DECLARED case table, so gutting this function left the section's output
    byte-identical (#687).
    """
    issues: list[str] = []
    seen: set[tuple[str, str]] = set()
    replayed = 0
    for case in DIVERGENCE_CASES:
        key = (case.target, case.position)
        if key in seen:
            continue
        seen.add(key)
        try:
            body = case.base_body()
        except _BODY_BUILD_ERRORS as exc:
            issues.append(
                f"{case.target} {case.position}: cannot build the control body: "
                f"{type(exc).__name__}: {exc}"
            )
            continue
        verdict = replay_bytes(case.target, body).verdict
        replayed += 1
        if verdict.get("status") != "accept":
            issues.append(
                f"{case.target} {case.position}: the CONTROL body (base value restored) "
                f"must be ACCEPTED, got {verdict.get('status')} "
                f"({verdict.get('error_class')}: {verdict.get('detail')})"
            )
    return issues, replayed


class _Check(NamedTuple):
    """One check this section runs.

    `run` returns `(issues, count)`; `count` is `None` for a check whose PASS
    line reports no number, and otherwise must be at least `minimum`.

    The section driver iterates `_CHECKS` rather than calling each helper by
    hand, so a helper whose result is never consumed is UNREPRESENTABLE.
    Before the PR #689 review the driver did call them by hand, one
    `issues.extend(...)` per helper, and deleting a single one of those lines
    left the section GREEN while its PASS line still printed the positive
    claim it had stopped checking -- measured, exit 0, on a tree carrying the
    verbatim #685 defect. That mattered most for
    `_trash_entry_shareable_tag_issues`, whose own docstring records that it
    is the ONLY pin for `codec/trash_entry.py` (no Rust twin, no committed
    seed, no replay target), so one deleted line retired the whole cover for
    #685. #687 filed the class; this table closes it.

    `minimum` is the second half of the same lesson: a count DERIVED from
    execution still says nothing if the table it iterates is empty, the
    fail-open `MIN_SCANNED_CODEC_MODULES` already closes for check 3
    (CLAUDE.md records "the rule PASSED printing `0 codec/ modules
    scanned`"). Measured before this fix: emptying `_SHAREABLE_TAG_BODIES`
    printed `PASS 2c: 0 ... rejected as rule 4` and returned ok=True. Each
    `minimum` is an ABSOLUTE constant, never `len()` of the table it guards --
    such a floor is emptied along with it.
    """

    label: str
    run: Callable[[], tuple[list[str], int | None]]
    minimum: int = 0


def _uncounted(fn: Callable[[], list[str]]) -> Callable[[], tuple[list[str], None]]:
    """Adapt a plain `() -> issues` helper to the table's `(issues, count)` shape."""
    return lambda: (fn(), None)


def _optional_key_issues() -> tuple[list[str], int]:
    """`optional_key_issues` bound to this section's own case table.

    DERIVED from the cases that actually run, and SCOPED to the map each one
    was planted in. A flat set of bare key names is many-to-one and credited a
    case in one map to an optional key in another (#679 review).
    """
    case_keys = frozenset((c.scope(), c.key()) for c in DIVERGENCE_CASES)
    return optional_key_issues(case_keys=case_keys, direct_keys=TRASH_ENTRY_DIRECT_KEYS)


#: Every check, in the order their PASS lines are printed. A row deleted here
#: is caught by [`EXPECTED_CHECK_COUNT`]; a row added without a PASS line is
#: caught by the same count.
_CHECKS: tuple[_Check, ...] = (
    _Check("rejection", _uncounted(_rejection_issues)),
    _Check("plant_integrity", _uncounted(_plant_integrity_issues)),
    _Check("control", _control_issues, minimum=10),
    _Check("trash_entry", _trash_entry_issues, minimum=3),
    _Check("trash_shareable_tag", _trash_entry_shareable_tag_issues, minimum=1),
    _Check("wire", _wire_issues, minimum=8),
    _Check("sanctioned_module", _uncounted(sanctioned_module_issues)),
    _Check("scan_floor", _uncounted(scan_floor_issues)),
    _Check("optional_key", _optional_key_issues, minimum=EXPECTED_OPTIONAL_KEY_COUNT),
    _Check("dispatch_totality", _uncounted(dispatch_totality_issues)),
)

#: How many rows `_CHECKS` holds. Pinned separately because a row and its PASS
#: line deleted together are invisible to the table itself -- the same reason
#: `EXPECTED_CASE_COUNT` is pinned beside `DIVERGENCE_CASES`.
EXPECTED_CHECK_COUNT = 10


def section_value_type_discipline() -> tuple[bool, list[str]]:
    if len(_CHECKS) != EXPECTED_CHECK_COUNT:
        # Return at once rather than falling through: the PASS lines below
        # index `counts` by label, so a missing row would raise a `KeyError`
        # that names no row (a bare `raised KeyError` FAIL since #682).
        return False, [
            f"  ISSUE: EXPECTED_CHECK_COUNT is {EXPECTED_CHECK_COUNT}, "
            f"_CHECKS holds {len(_CHECKS)}"
        ]

    issues: list[str] = []
    if len(DIVERGENCE_CASES) != EXPECTED_CASE_COUNT:
        issues.append(
            f"EXPECTED_CASE_COUNT is {EXPECTED_CASE_COUNT}, the table holds "
            f"{len(DIVERGENCE_CASES)}"
        )

    counts: dict[str, int | None] = {}
    for check in _CHECKS:
        check_issues, count = check.run()
        issues.extend(check_issues)
        counts[check.label] = count
        if count is not None and count < check.minimum:
            issues.append(
                f"check {check.label!r} ran {count} case(s), floor is {check.minimum} "
                f"-- a count derived from execution still proves nothing if the "
                f"table it iterates was emptied"
            )

    lines = [
        f"PASS 1: {len(DIVERGENCE_CASES)} measured acceptance divergences, each rejected",
        f"PASS 1a/1b: every committed base re-encodes byte-identically and all "
        f"{len(DIVERGENCE_CASES)} plants are distinct",
        f"PASS 1c: {counts['wire']} wire/ integer position(s) reject a bool "
        f"(wire/vault_toml 6, wire/card 2)",
        f"PASS 2: {counts['control']} control bodies accepted (the decoder discriminates)",
        f"PASS 2b: {counts['trash_entry']} codec/trash_entry.py position(s) rejected, "
        f"plus the all-valid control",
        f"PASS 2c: {counts['trash_shareable_tag']} trash_entry shareable-tag body(ies) "
        f"rejected as rule 4, not RecursionError (#685)",
        f"PASS 3: {scanned_module_count()} codec/ modules scanned (floor "
        f"{MIN_SCANNED_CODEC_MODULES}), none writes "
        f"`isinstance(..., int)` outside integer_rules.py",
        f"PASS 4: {counts['optional_key']} optional key(s) across {len(KEY_SET_PAIRS)} paired "
        f"key sets, each covered (expected {EXPECTED_OPTIONAL_KEY_COUNT})",
        "PASS 4b: record.py's and card.py's wire-order dispatches have an arm for "
        "every declared key, and each fall-through still fires on an undeclared one",
    ]
    for issue in issues:
        lines.append(f"  ISSUE: {issue}")
    return (not issues, lines)
