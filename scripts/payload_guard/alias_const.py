"""Type-alias and `const` discovery for the error-payload hygiene guard (#874).

Moved verbatim out of `payload_guard/discovery.py` in #874 -- the "alias +
const discovery group" #495 named as that file's second seam. Everything
here reads one file's DISCOVERY VIEW and reports which `type X = Y;`
aliases and which `const` / `static` names it declares at module scope;
`resolve_consts` applies the cross-file collision-drop to the const half.
`discovery.py`'s `discover_declarations` and `_discover_tier_inputs` are the
callers that aggregate these into the tier-3/4 inputs `is_data_free` reads.

Depends on `scopes._inside` alone, so it sits between `scopes` and
`discovery` in this package's dependency order (see `scopes.py`).
"""

from __future__ import annotations

import re

from payload_guard.scopes import _inside


# `type Name = ` — only the head. The right-hand side is NOT `[^;]+` up to
# the next `;`: a fixed-size array alias like `type Fingerprint = [u8; 16];`
# has a `;` INSIDE the brackets (separating element type from length), so a
# naive "stop at the first semicolon" regex truncates the RHS to `[u8`. See
# `find_type_aliases`, which tracks bracket depth instead.
TYPE_ALIAS_HEAD_RE = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*")


def find_type_aliases(
    src: str, excluded_spans: list[tuple[int, int]] | None = None
) -> dict[str, str]:
    """Map alias name -> right-hand-side text for every module-scope `type X
    = Y;` in the DISCOVERY VIEW, respecting `[`/`(`/`{`/`<` nesting so a `;`
    inside e.g. `[u8; 16]` doesn't end the match early. A `type X = Y;` whose
    match START falls inside `excluded_spans` — most importantly a trait's or
    an `impl`'s ASSOCIATED type, which is a per-impl binding rather than a
    free-standing alias any field elsewhere could reference by that name — is
    skipped.
    """
    excluded_spans = excluded_spans or []
    aliases: dict[str, str] = {}
    for m in TYPE_ALIAS_HEAD_RE.finditer(src):
        if _inside(m.start(), excluded_spans):
            continue
        i, n = m.end(), len(src)
        depth = 0
        start = i
        while i < n:
            ch = src[i]
            if ch in "([{<":
                depth += 1
            elif ch in ")]}>":
                depth -= 1
            elif ch == ";" and depth == 0:
                break
            i += 1
        aliases[m.group(1)] = " ".join(src[start:i].split())
    return aliases


# `const NAME: Type = ` — requires the literal `const` keyword (never matches
# `static`, on purpose — see `find_consts`) and a `:` immediately after the
# name (never matches `const fn name(...)`, since `fn` there is followed by
# an argument list, not a colon).
CONST_RE = re.compile(r"\bconst\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[^=;]+=")
# `static NAME:` / `static mut NAME:` — never a credit, always a SHADOW; see
# `find_const_shadows`.
STATIC_RE = re.compile(r"\bstatic\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:")


def find_consts(
    src: str, excluded_spans: list[tuple[int, int]] | None = None
) -> list[str]:
    """Bare names of every MODULE-SCOPE `const NAME: Type = value;` in the
    DISCOVERY VIEW, one entry per declaration (repeats are meaningful — see
    `resolve_consts`).

    Only `const`, never `static` — a Rust `const` is required by the
    compiler to be evaluable at COMPILE TIME (a non-const-evaluable
    initializer is a compile error), so it cannot carry runtime content
    regardless of its declared type: that guarantee is stronger than, and
    independent of, `DATA_FREE_TYPES`. A `static` (even an immutable one, let
    alone `static mut`) does not carry the same guarantee — a
    `static X: LazyLock<String>` is a perfectly ordinary way to hold runtime
    data behind a SCREAMING_SNAKE_CASE name — so `CONST_RE` is deliberately
    anchored on the literal `const` keyword, and `find_const_shadows` treats
    every `static` as actively DISQUALIFYING the name. `const fn name(...)`
    (a function, not a value) is also excluded: the regex requires a `:`
    immediately after the captured name, which a function's argument list
    never has.

    `excluded_spans` carries every scope a bare `{NAME}` capture cannot
    reach — non-module blocks (`fn` bodies, `trait` bodies, `impl` bodies:
    an ASSOCIATED const is a per-impl binding, not a free name) and
    `#[cfg(test)]`-gated items (not part of the shipped crate). See
    `non_module_block_spans` / `cfg_test_spans`.

    The anonymous `const _: () = ...;` form is dropped: `_` is not a name any
    placeholder can capture.

    Unlike `find_type_aliases` / the enum spellings in `discover_declarations`,
    only the BARE name is ever registered: a format-string placeholder
    `{NAME}` can only capture a bare, unqualified identifier — Rust's
    captured-identifier syntax does not accept a path — so a qualified
    spelling would never be looked up. That is also why consts get
    `resolve_consts`'s collision-drop instead: with no qualified spelling to
    disambiguate on, a bare name is all there is.
    """
    excluded_spans = excluded_spans or []
    names: list[str] = []
    for m in CONST_RE.finditer(src):
        if _inside(m.start(), excluded_spans):
            continue
        if m.group(1) == "_":
            continue
        names.append(m.group(1))
    return names


def find_const_shadows(
    src: str, excluded_spans: list[tuple[int, int]] | None = None
) -> set[str]:
    """Bare names that DISQUALIFY themselves from the const tier.

    Two kinds, both of which mean "a `{NAME}` capture of this spelling is not
    demonstrably a module-scope `const`":

    1. Every `static NAME: ...` — anywhere, at any scope. `static` is the
       other thing a bare SCREAMING_SNAKE_CASE identifier commonly resolves
       to, and it carries no compile-time-evaluation guarantee. This is the
       concrete counter-witness that killed the previous round's tree-global
       bare-name const union: a file declaring
       `pub static LEAKY_NAME: LazyLock<String> = ...` and capturing
       `{LEAKY_NAME}` correctly denied ON ITS OWN, but an unrelated,
       later-sorted file adding `pub const LEAKY_NAME: usize = 16;` made the
       finding DISAPPEAR. The guard's claim is "this placeholder RESOLVES TO
       a const", which is a name-resolution claim; a union over bare names
       does not establish it, and `static` is exactly the collision partner
       that proves so.
    2. Every `const NAME: ...` declared inside `excluded_spans` — a `fn`
       body, a `trait` body, an `impl` body, or a `#[cfg(test)]` item. Such a
       declaration is not a credit (see `find_consts`), and its EXISTENCE is
       evidence that this spelling means more than one thing in this tree.
    """
    excluded_spans = excluded_spans or []
    names: set[str] = set()
    for m in STATIC_RE.finditer(src):
        names.add(m.group(1))
    for m in CONST_RE.finditer(src):
        if m.group(1) != "_" and _inside(m.start(), excluded_spans):
            names.add(m.group(1))
    return names


def resolve_consts(declared: list[str], shadows: frozenset[str]) -> frozenset[str]:
    """The const tier's credited name set: a bare name is credited only when
    the guard saw EXACTLY ONE module-scope `const` declaration of it across
    everything it scanned, and saw nothing that disqualifies the spelling.

    This is the same collision-drop discipline `find_type_aliases` already
    gets in `run_real_scan`, for the same reason: a spelling that resolves to
    more than one declaration has not been RESOLVED, and a guard that guesses
    which one is "real" is a guard that can be aimed. Dropping costs nothing
    but a fail-closed `UNPARSED` finding a human then reads; guessing costs a
    silent pass.
    """
    counts: dict[str, int] = {}
    for name in declared:
        counts[name] = counts.get(name, 0) + 1
    return frozenset(
        name for name, count in counts.items() if count == 1 and name not in shadows
    )
