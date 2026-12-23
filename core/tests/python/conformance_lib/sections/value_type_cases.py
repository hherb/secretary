"""Section VT's case table -- the plants and the 16 measured acceptance
divergences checks 1, 1a/1b, 2 and 4 iterate (#669).

Split out of `value_type_discipline.py` (#683) so that file stays under the
500-line split threshold. A verbatim move: what each row plants and what it
asserts are unchanged. Why the table has the shape it does -- a control per
case, a token iff the target is token-compared -- is recorded in that file's
module docstring, beside the checks that consume it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from conformance_lib import fixtures

# The committed accepting bases each family of cases is built from.
_CARD_BASE = "with_sigs.cbor"
_TOML_BASE = "golden.toml"
_MANIFEST_BASE = "uniq__control__all_distinct.bin"

# `manifest_body`'s two token spellings, measured against `manifest/token.rs`.
_WRONG_TYPE = "wrong_type"
_OUT_OF_RANGE = "integer_out_of_range"


# ---------------------------------------------------------------------------
# Plants
# ---------------------------------------------------------------------------


def _cbor_sub(base: bytes, path: tuple, value: object) -> bytes:
    """`base` with `path` replaced by `value`, re-encoded canonically.

    `cbor2.dumps(..., canonical=True)` reproduces every committed base byte
    for byte with nothing substituted, so a case body differs from its base
    at exactly the planted position.
    """
    import cbor2

    root = cbor2.loads(base)
    node = root
    for step in path[:-1]:
        node = node[step]
    # The LAST step must already exist. `node[key] = value` on a dict INSERTS
    # when the key is absent, so a misspelled position -- or a wire key renamed
    # in `codec/` later -- silently added an unrecognised key and left the real
    # value untouched. The body was then rejected as "unknown field", which
    # check 1 counted as a pass for a position it never exercised (measured,
    # #679 review). `_toml_sub` raises for the same reason, and the Rust twin
    # panics at `acceptance_seeds_helpers::set_at`.
    last = path[-1]
    if isinstance(node, dict):
        if last not in node:
            raise ValueError(
                f"_cbor_sub: no key {last!r} at path {path!r}; the plant would "
                f"INSERT rather than substitute, testing nothing"
            )
    else:
        node[last]  # IndexError if the index is out of range.
    node[last] = value
    return cbor2.dumps(root, canonical=True)


def _toml_sub(base: str, key: str, literal: str) -> bytes:
    """`base` with the assignment to `key` replaced by `key = literal`.

    Matches on the assignment's own key, not on a substring, so a value that
    happens to spell another key's name cannot be rewritten by accident.
    """
    out: list[str] = []
    replaced = False
    for line in base.splitlines():
        if not replaced and "=" in line and line.split("=", 1)[0].strip() == key:
            out.append(f"{key} = {literal}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        raise ValueError(f"no assignment to {key!r} in the base vault.toml")
    return ("\n".join(out) + "\n").encode()


def _card_base() -> bytes:
    return (fixtures.fuzz_seed_dir("contact_card") / _CARD_BASE).read_bytes()


def _toml_base_text() -> str:
    return (fixtures.fuzz_seed_dir("vault_toml") / _TOML_BASE).read_text()


def _manifest_base() -> bytes:
    """The committed all-distinct manifest, with `trash[0]`'s two OPTIONAL
    keys present so both are reachable.

    They are absent from every committed body, which is precisely why the
    corpus never reached them: an unvalidated key that nothing emits is
    invisible until someone plants one.
    """
    import cbor2

    raw = (fixtures.fuzz_seed_dir("manifest_body") / _MANIFEST_BASE).read_bytes()
    root = cbor2.loads(raw)
    root["trash"][0]["fingerprint"] = bytes(32)
    root["trash"][0]["purged_at_ms"] = 7
    return cbor2.dumps(root, canonical=True)


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


#: Mirrors which targets `core/tests/differential_replay_helpers/targets.rs`'s
#: `Target::comparison` token-compares. Python had no copy of that classification, so the
#: rule "pin a token iff the target has a taxonomy" lived only in prose. It
#: lacked `contact_card` from #698 until #700, so the card rows below pinned no
#: token although CI compares that target's tokens; check 1 now derives the
#: answer from the decoder instead of trusting this copy.
TOKEN_COMPARED_TARGETS = frozenset({"record", "manifest_body", "block_file", "contact_card", "bundle_file"})


@dataclass(frozen=True)
class Case:
    """One measured acceptance divergence."""

    target: str
    position: str
    substitution: str
    #: Build the body carrying the fault.
    plant: Callable[[], bytes]
    #: Build the body with the base value restored -- check 2's control.
    base_body: Callable[[], bytes]
    #: The rule BOTH decoders must name, or `None` where the target has no
    #: token taxonomy (#641) and only the verdict is compared.
    token: str | None

    def __post_init__(self) -> None:
        # A row must pin a rule IFF its target is token-compared. `token=None`
        # on a token-compared target silently degrades the row to verdict-only
        # on a target whose tokens CI compares; a token on a target with no
        # taxonomy pins a distinction that target cannot make. Both were
        # representable and neither was checked (#679 review).
        if (self.token is not None) != (self.target in TOKEN_COMPARED_TARGETS):
            raise ValueError(
                f"{self.label()}: token={self.token!r} disagrees with target "
                f"{self.target!r} (token-compared: "
                f"{self.target in TOKEN_COMPARED_TARGETS})"
            )

    def label(self) -> str:
        return f"{self.target} {self.position} := {self.substitution}"

    def scope(self) -> str:
        """The `target:map` this case's position sits in.

        Check 4 credits a case to an optional key only within its own scope.
        A bare key name is a MANY-TO-ONE namespace: a `fingerprint` case
        planted in one map credited an optional `fingerprint` in another
        (measured) -- the mis-crediting the AST census was rejected for.
        """
        if "[" in self.position:
            return f"{self.target}:{self.position.split('[', 1)[0]}[]"
        return f"{self.target}:"

    def key(self) -> str:
        """The bare key name at the end of `position`."""
        return self.position.rsplit(".", 1)[-1]


def _card_case(position: str) -> Case:
    return Case(
        target="contact_card",
        position=position,
        substitution="bool",
        plant=lambda: _cbor_sub(_card_base(), (position,), True),
        base_body=_card_base,
        token=_WRONG_TYPE,
    )


def _toml_case(key: str) -> Case:
    return Case(
        target="vault_toml",
        position=key,
        substitution="bool",
        plant=lambda: _toml_sub(_toml_base_text(), key, "true"),
        base_body=lambda: _toml_base_text().encode(),
        token=None,
    )


def _trash_case(key: str, substitution: str, value: object, token: str) -> Case:
    return Case(
        target="manifest_body",
        position=f"trash[0].{key}",
        substitution=substitution,
        plant=lambda: _cbor_sub(_manifest_base(), ("trash", 0, key), value),
        base_body=_manifest_base,
        token=token,
    )


def _build_cases() -> tuple[Case, ...]:
    cases: list[Case] = []

    # M1 -- `isinstance(x, int)` with no bool exclusion. Eight positions.
    cases.append(_card_case("card_version"))
    cases.append(_card_case("created_at"))
    for key in (
        "format_version",
        "suite_id",
        "created_at_ms",
        "memory_kib",
        "iterations",
        "parallelism",
    ):
        cases.append(_toml_case(key))

    # M2 -- `TrashEntry`'s two OPTIONAL keys, validated by nothing. Four
    # substitutions each, chosen so that a PARTIAL fix still reds: a
    # bool-only guard leaves `text` and `bytes` accepted, and a type check
    # without the length or range check leaves `short` / `negative` accepted.
    cases.append(_trash_case("fingerprint", "bool", True, _WRONG_TYPE))
    cases.append(_trash_case("fingerprint", "text", "x", _WRONG_TYPE))
    cases.append(_trash_case("fingerprint", "short-bstr", b"\x00", _WRONG_TYPE))
    cases.append(_trash_case("fingerprint", "negative", -1, _WRONG_TYPE))
    cases.append(_trash_case("purged_at_ms", "bool", True, _WRONG_TYPE))
    cases.append(_trash_case("purged_at_ms", "text", "x", _WRONG_TYPE))
    cases.append(_trash_case("purged_at_ms", "bstr", b"\x00", _WRONG_TYPE))
    cases.append(_trash_case("purged_at_ms", "negative", -1, _OUT_OF_RANGE))

    return tuple(cases)


DIVERGENCE_CASES: tuple[Case, ...] = _build_cases()

#: The measured population. Stated so a row lost in an edit is visible in the
#: run output rather than silently reducing what this section checks.
EXPECTED_CASE_COUNT = 16
