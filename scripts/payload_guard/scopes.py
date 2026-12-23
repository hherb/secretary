"""Scope-span machinery for the error-payload hygiene guard (#874).

Moved verbatim out of `payload_guard/discovery.py` in #874, which was still
1012 lines after #495's split. Everything here answers one question: "which
character ranges of a file are NOT shipped module scope" -- non-`mod` brace
blocks, and `#[cfg(test)]`-gated items in their two polarities (the
permissive `CFG_TEST_RE` for CREDIT registries, the strict
`CFG_TEST_STRICT_RE` for fail-open SKIP lists). It decides no rule and
grants no credit on its own.

It sits BELOW every other discovery module in this package's dependency
order (`config` -> `lexer`, `parsing` -> `types`, `use_tree`, `scopes` ->
`alias_const`, `decoys` -> `discovery` -> `rules/*` -> `scan`), and depends
on `lexer` alone, which is what lets `rules/e2.py`, `rules/e3.py` and
`rules/e5.py` import these spans without reaching into `discovery.py`.
"""

from __future__ import annotations

import re

from payload_guard.lexer import balanced_braces, discovery_view


# A `mod name {` block header, anchored at the END of the text preceding a
# `{`. `non_module_block_spans` uses it to tell the ONE kind of brace block
# that does not change an item's "is this declared at module scope?" status
# from every other kind (fn body, impl body, trait body, struct/enum body,
# match arm, closure, ...).
MOD_HEADER_RE = re.compile(r"(?:^|[^A-Za-z0-9_])mod\s+[A-Za-z_][A-Za-z0-9_]*\s*$")
# `#[cfg(test)]` and friends (`#[cfg(all(test, ...))]`, `#[cfg_attr(test, ...)]`).
# Matching on `\btest\b` inside the attribute's parentheses is safe on the
# DISCOVERY VIEW specifically: string literals are blanked there, so a
# `#[cfg(feature = "test-utils")]` does not match. There is no
# `#[cfg(not(test))]` under `core/src/**` today; were one added, this would
# over-match it and drop a declaration — the fail-CLOSED direction.
CFG_TEST_RE = re.compile(r"#\[cfg(?:_attr)?\s*\([^\]]*\btest\b[^\]]*\)\s*\]")

# The STRICT form, for the consumers where an exclusion is fail-OPEN (#496).
#
# `CFG_TEST_RE` matches on the PRESENCE of the token `test` anywhere in the
# attribute's parentheses. For the CREDIT registries in `discovery.py` that is
# the fail-CLOSED direction, exactly as their docstrings say: over-matching
# drops a declaration, so fewer names vouch for anything.
#
# For the three rules that consume these spans as a SKIP LIST
# (`rules/e2.py`, `rules/e3.py`'s construction sites, `rules/e5.py`, plus
# `discovery.py`'s `discover_error_struct_declarations`) the polarity
# INVERTS: dropping an item means NOT SCANNING it. Under `CFG_TEST_RE` three
# ordinary, compiling, shipped-code spellings therefore silenced a real
# violation (verified by execution in #496's review):
#
#   #[cfg(not(test))]                    -- the strongest "this is production"
#                                           marker there is
#   #[cfg_attr(test, allow(dead_code))]  -- and every other `cfg_attr(test, ..)`
#   #[cfg(all(feature = "x", not(test)))]
#
# This matcher recognises ONLY the two spellings that genuinely mean
# "test-only": `#[cfg(test)]` and `#[cfg(all(test, ...))]`. Anything else
# containing `test` is not an exclusion, so it gets SCANNED — the fail-closed
# reading for a skip list. `cfg_attr` is excluded outright: it never removes
# an item from the build, it only adds attributes to it under a predicate.
#
# This is the "the fail-closed argument is per-PASS, not global" lesson from
# the entry point's LIMITS section, recurring in a different pass.
CFG_TEST_STRICT_RE = re.compile(
    r"#\[cfg\s*\(\s*test\s*\)\s*\]"
    r"|#\[cfg\s*\(\s*all\s*\(\s*test\s*,[^\]]*\)\s*\)\s*\]"
)


def non_module_block_spans(src: str) -> list[tuple[int, int]]:
    """Character-offset `[start, end)` ranges of every brace block in the
    DISCOVERY VIEW that is NOT a `mod name { ... }` block.

    A declaration is at MODULE SCOPE — the only scope from which a bare name
    can be referenced by a sibling item, and the only scope a `{NAME}` format
    capture in a `thiserror`-generated `Display` impl can reach — exactly
    when it sits inside no such span. One mechanism therefore excludes every
    non-module scope at once: `fn` bodies, `trait` bodies, `impl` bodies
    (this subsumes and replaces the earlier impl-block-only exclusion),
    `struct`/`enum` bodies, blocks, closures and `match` arms.

    Block kind is decided by the text between the previous `{`/`}`/`;` and
    the opening brace — the item's header — matched against `MOD_HEADER_RE`.
    """
    spans: list[tuple[int, int]] = []
    stack: list[tuple[int, bool]] = []
    header_start = 0
    for i, ch in enumerate(src):
        if ch == "{":
            stack.append((i, bool(MOD_HEADER_RE.search(src[header_start:i]))))
            header_start = i + 1
        elif ch == "}":
            if stack:
                start, is_mod = stack.pop()
                if not is_mod:
                    spans.append((start, i + 1))
            header_start = i + 1
        elif ch == ";":
            header_start = i + 1
    return spans


def cfg_test_spans(
    src: str, pattern: re.Pattern[str] = CFG_TEST_RE
) -> list[tuple[int, int]]:
    """Character-offset `[start, end)` ranges of every `#[cfg(test)]`-gated
    item in the DISCOVERY VIEW, attribute included.

    `pattern` selects the polarity: the default `CFG_TEST_RE` is the
    permissive matcher the CREDIT registries want (over-matching = fewer
    credits = fail-closed), and `CFG_TEST_STRICT_RE` is what a fail-OPEN
    SKIP-LIST consumer must pass instead. See `CFG_TEST_STRICT_RE`.

    A test-only declaration is not part of the shipped crate and must not
    vouch for a name a shipped `#[error("...")]` message captures. Six of the
    134 bare `const` names the round-3 rule harvested tree-wide came from
    `#[cfg(test)] mod tests { ... }` blocks — one of them literally named
    `SECRET_FIELD_NAME`.
    """
    spans: list[tuple[int, int]] = []
    n = len(src)
    for m in pattern.finditer(src):
        i = m.end()
        # Skip whitespace and any further attributes stacked on the item.
        while i < n:
            while i < n and src[i] in " \t\r\n":
                i += 1
            if i + 1 < n and src[i] == "#" and src[i + 1] == "[":
                depth, j = 0, i + 1
                while j < n:
                    if src[j] == "[":
                        depth += 1
                    elif src[j] == "]":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
                i = j
                continue
            break
        # The gated item runs to its balanced `{...}` body, or to the `;`
        # that ends a body-less item (`#[cfg(test)] mod tests;`).
        depth, j, end = 0, i, n
        while j < n:
            c = src[j]
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif depth == 0 and c == "{":
                body, _ = balanced_braces(src[j:])
                end = j + len(body)
                break
            elif depth == 0 and c == ";":
                end = j + 1
                break
            j += 1
        spans.append((m.start(), end))
    return spans


def _inside(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in spans)


def discovery_cfg_test_spans(raw: str) -> list[tuple[int, int]]:
    r"""`cfg_test_spans`, computed over the DISCOVERY VIEW rather than
    `strip_comments`.

    `CFG_TEST_RE`'s own docstring states its `\btest\b` match is safe "on
    the DISCOVERY VIEW specifically: string literals are blanked there" —
    over `strip_comments` alone, a hypothetical
    `#[cfg(feature = "test-utils")]` would false-positive-match and exclude
    a SHIPPED declaration from a sweep, which is the fail-OPEN direction for
    a discovery pass that only ever REMOVES a candidate from being checked.
    `scan_bridge_plain_declarations` and `discover_error_struct_names`
    locate their own candidates on `strip_comments` (matching the module
    docstring's "comments-blanked view" — the same view `scan_source` uses
    to locate `#[error(`), but every span this module computes preserves
    LENGTH and LINE COUNT (`check_view_invariants` pins that), so an offset
    valid against ONE view is valid against ANY of them; there is no need
    to re-derive a candidate's own match against `discovery_view`, only to
    compute the EXCLUSION spans against it.

    Despite the name, this is general-purpose — not bridge-specific — and
    is used for BOTH scan roots wherever a `#[cfg(test)]` exclusion is
    needed against test-only content vouching for something shipped.

    CREDIT-registry polarity: over-matching drops a declaration, so fewer
    names vouch for anything. A fail-OPEN skip-list consumer must call
    `discovery_cfg_test_spans_strict` instead.
    """
    return cfg_test_spans(discovery_view(raw))


def discovery_cfg_test_spans_strict(raw: str) -> list[tuple[int, int]]:
    """`discovery_cfg_test_spans` under `CFG_TEST_STRICT_RE` (#496).

    For every consumer that treats these spans as a SKIP LIST — rules E2,
    E3's construction sites, E5, and `discover_error_struct_declarations` —
    an over-match means NOT SCANNING a shipped item. Read
    `CFG_TEST_STRICT_RE` for the three compiling spellings that silenced a
    real violation before this split existed.
    """
    return cfg_test_spans(discovery_view(raw), CFG_TEST_STRICT_RE)
