"""Rust `use`-tree parsing and foreign-name resolution for the error-payload
hygiene guard (#474, #480, #486).

Moved verbatim out of `payload_guard/discovery.py` in #495, which had come to
hold two unrelated parsers. This module answers "which bare names does this
file bind to something OUTSIDE the crate, and which module path does the file
itself sit at"; `discovery.py` keeps "what got declared, and which recursion
tier it belongs to".

THE POLARITY HERE IS THE OPPOSITE OF `discovery.py`'s. `foreign_use_names` is
this guard's credit-WITHDRAWAL pass: hiding a `use` from it RESTORES trust,
so its failure direction is fail-OPEN, where every credit registry in
`discovery.py` fails closed. Its docstring carries the full argument and
names the controls that pin both halves of its union (P38/P39 and P41). Read
it before changing which view any function here reads.

The dependency is one-directional: `discovery.py` imports
`module_path_segments` from here, `scan.py` and `selftest.py` import
`foreign_use_names`, and nothing here calls back into the alias, const or
declaration tiers. In the package's dependency order this module sits beside
`types`, below `discovery` (`config` -> `lexer`, `parsing` -> `types`,
`use_tree` -> `discovery` -> `rules/*` -> `scan`).
"""

from __future__ import annotations

import bisect
import re
from pathlib import Path

from payload_guard.config import LOCAL_USE_ROOTS
from payload_guard.lexer import discovery_view, strip_comments
from payload_guard.parsing import split_top_level


USE_HEAD_RE = re.compile(r"\buse\s+")
# `mod name;` / `mod name { ... }`. Rust 2018 UNIFORM PATHS let a `use` start
# at a module declared in the CURRENT module, with no `crate::`/`self::`
# prefix — `core/src/vault/mod.rs` really does write `pub use block::{...};`
# beside its `pub mod block;`. Such a root is intra-crate, so it must not be
# mistaken for a third-party crate name.
MOD_DECL_RE = re.compile(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*[;{]")


def top_level_mod_names(view: str) -> set[str]:
    """Names of the modules this file declares AT ITS TOP LEVEL (brace depth
    0 in the discovery view).

    Only a top-level `mod name;` / `mod name { }` puts `name` in scope as the
    first segment of a uniform-path `use`. A NESTED one does not, and treating
    it as though it did is a bypass rather than a nicety:
    `mod outer { pub mod std { } }` compiles happily alongside
    `use std::io::Error;` (no E0659 — the nested `std` is not in scope here),
    and an unscoped harvest would then read that `use` as intra-crate and stop
    withdrawing the bare `Error` credit. `mod thiserror;` and a `mod std;`
    written textually AFTER the `use` are the same class.

    Reads the DISCOVERY VIEW, not raw: this function GRANTS local-ness, i.e.
    it suppresses a withdrawal, so its failure mode must be to find FEWER
    modules, not more. See `foreign_use_names`.
    """
    opens = [i for i, c in enumerate(view) if c == "{"]
    closes = [i for i, c in enumerate(view) if c == "}"]
    names: set[str] = set()
    for m in MOD_DECL_RE.finditer(view):
        depth = bisect.bisect_left(opens, m.start()) - bisect.bisect_left(
            closes, m.start()
        )
        if depth == 0:
            names.add(m.group(1))
    return names


def _use_bound_names(tree: str, parent_last: str | None = None) -> set[str]:
    """Every name a `use` tree binds into its file's namespace.

    Handles `a::b::C`, `a::b::C as D`, `a::{B, c::{D, self}}` and `a::*`
    (which binds nothing this function can enumerate — see
    `foreign_use_names`).
    """
    tree = tree.strip()
    if not tree:
        return set()
    brace = tree.find("{")
    if brace != -1:
        prefix = tree[:brace].strip().rstrip(":").strip()
        close = tree.rfind("}")
        inner = tree[brace + 1 : close if close > brace else len(tree)]
        segs = [s.strip() for s in prefix.split("::") if s.strip()]
        last = segs[-1] if segs else parent_last
        out: set[str] = set()
        for part in split_top_level(inner):
            out |= _use_bound_names(part, last)
        return out
    if " as " in tree:
        alias = tree.split(" as ")[-1].strip()
        return {alias} if alias and alias != "_" else set()
    segs = [s.strip() for s in tree.split("::") if s.strip()]
    if not segs:
        return set()
    leaf = segs[-1]
    if leaf == "*":
        return set()
    if leaf == "self":
        if len(segs) >= 2:
            return {segs[-2]}
        return {parent_last} if parent_last else set()
    return {leaf}


def foreign_use_names(raw: str) -> frozenset[str]:
    """Bare names this FILE binds to something OUTSIDE the crate.

    Tree-global discovery registers a BARE spelling for every `core`-local
    thiserror enum, type alias and const it finds, and `is_data_free` then
    credits that spelling anywhere in the tree. That is a name-resolution
    claim, and a `use` statement is the one piece of evidence a
    pattern-matcher can actually read that CONTRADICTS it:

        use std::io::Error;          // in this file, `Error` is std's
        ...
        K1BareIoError(#[from] Error) // NOT crate::error::Error

    `core/src/error.rs` declares `pub enum Error` with `#[error(` in its
    body, so the bare spelling `Error` is registered tree-wide — which made
    that variant pass silently even though `std::io::Error` renders a
    filesystem path. Every name bound here is removed from the BARE-name
    credits when this file is scanned; qualified spellings
    (`crate::unlock::UnlockError`, `device_file::DeviceFileError`) are
    untouched, since a path cannot be shadowed by a `use`.

    Roots `crate` / `super` / `self` are intra-crate and are skipped: those
    resolve to items this guard does scan. So is a root naming a TOP-LEVEL
    module of the same file (`top_level_mod_names`) — Rust 2018 uniform paths
    make `pub use block::{BlockError, ...};` beside `pub mod block;` an
    ordinary intra-crate re-export, and treating it as a third-party crate
    named `block` produced four spurious findings in `core/src/vault/mod.rs`.
    TOP-LEVEL is load-bearing and was not always so: harvesting every
    `mod NAME` at any depth meant `mod outer { pub mod std { } }` — which
    compiles, because the nested `mod std` is not in scope at file top level —
    silently reclassified `use std::io::Error;` as intra-crate and handed the
    bypass back. Nothing under `core/src/**` collides today; the narrowing is
    for the code that has not been written yet.

    THIS PASS DELIBERATELY READS THE RAW SOURCE, not `discovery_view`.
    Everywhere else, a lexer bug that HIDES text loses a credit and so
    produces a finding — the fail-closed direction. This pass is the
    inversion: it WITHDRAWS credits, so hiding a `use` here would RESTORE
    one. A #486 review demonstrated exactly that against the earlier
    scanner — `fn zz_q() -> char { '"' }` desynced the string state across the
    following `use std::io::Error;`, the `use` was blanked, the withdrawal
    never happened, and the bypass an earlier fix closed came back. Reading raw means
    the failure mode is OVER-withdrawal (a `use` written inside a comment or a
    string costs that file a bare-name credit it may not have needed), which
    is noise in the safe direction and cannot resurrect a credit. The
    `local_roots` half — which RESTORES credit — reads `discovery_view`
    instead, for the mirror-image reason.

    LIMIT: a glob (`use some_crate::*;`) binds names this function cannot
    enumerate. Every glob under `core/src/**` today is an intra-crate
    `use super::*;` inside a `#[cfg(test)] mod tests`, plus
    `use proptest::prelude::*;`. A future foreign glob would leave the
    bare-name credit in place — the same residual "not a real import
    resolver" risk the module docstring's LIMITS already records.

    BOTH HALVES OF THE UNION ARE LOAD-BEARING, AND BOTH ARE NOW PINNED.
    P38/P39 fail if this pass reads the BLANKED view alone (an unterminated
    block comment runs to end-of-input and swallows the `use`). P41 fails if
    it reads the RAW source alone (`use std::/*why*/io::Error;` — `/` is not
    in `USE_TREE_CHARS_RE`, so an inline `/*...*/` is rejected by
    `_looks_like_use_tree`'s character-class gate before its adjacency check
    ever runs, and the raw read returns nothing). Until #482 only the first
    direction was covered, and the uncovered one is the fail-OPEN direction:
    this is the single pass in this guard where HIDING text GRANTS trust
    rather than withholding it, so
    "blanking can only ever HIDE text, therefore discovery is fail-closed" —
    true for the three CREDIT registries — is FALSE here. That asymmetry is
    exactly what made the missing control easy to miss.
    """
    local_roots = LOCAL_USE_ROOTS | top_level_mod_names(discovery_view(raw))
    # Two independent reads, unioned. Neither is trusted alone:
    #   RAW  — nothing can hide a `use` from it, which is the property this
    #          pass needs; but `use` is also an ordinary English word, so
    #          every doc comment saying "we use the manifest" would bind
    #          nonsense. `_looks_like_use_tree` filters those out. It is a
    #          NOISE filter, not a security control: everything it rejects is
    #          recovered by the second read whenever it was really code.
    #   COMMENTS-BLANKED — no prose, so no filter needed. Catches the shapes
    #          the filter rejects, e.g. `use std::/*why*/io::Error;`.
    # Union, so a `use` has to escape BOTH to escape the withdrawal.
    names = _scan_use_bindings(raw, local_roots, require_use_tree=True)
    names |= _scan_use_bindings(
        strip_comments(raw), local_roots, require_use_tree=False
    )
    return frozenset(names)


# A `use` tree is punctuation and identifiers, never prose. Both checks are
# needed: the character class alone still admits "the manifest", and the
# adjacency check alone still admits "`Foo` here".
#
# `|` is in the class ONLY because `_looks_like_use_tree` substitutes it for
# the ` as ` renaming keyword before matching. Omitting it made the
# normalisation defeat the very check it exists to enable — see there.
USE_TREE_CHARS_RE = re.compile(r"^[A-Za-z0-9_:{}*,|\s]+$")
USE_TREE_PROSE_RE = re.compile(r"[A-Za-z0-9_]\s+[A-Za-z0-9_]")


def _looks_like_use_tree(tree: str) -> bool:
    """Whether `tree` could be a Rust use tree rather than English prose.

    Two identifier-ish words separated by whitespace never occur in a use
    tree — except across the ` as ` renaming keyword, which is normalised
    away first. `use std :: io :: Error;` (spaces around `::`) is valid Rust
    and still passes, because a colon is not an identifier character.

    The `|` substituted for ` as ` MUST be a member of `USE_TREE_CHARS_RE`,
    or the normalisation inverts its own purpose: it was not, so EVERY
    `use foo::Bar as Baz;` failed the character-class check and this
    function returned False — the exact opposite of what the paragraph above
    claims. Measured over `core/src/**`, that left the raw read withdrawing
    52 names against the blanked read's 61 (union 67), so 15 withdrawals —
    every `use ... as ...` in the tree — rested on the blanked read ALONE.
    That read is the one a lexer desync can silently disarm, and the whole
    point of the union in `foreign_use_names` is that no single read is
    trusted. With `|` in the class the raw read withdraws all 67, a strict
    superset of the union, and the real scan's verdict is unchanged.
    """
    collapsed = " ".join(tree.split()).replace(" as ", "|")
    if not collapsed or not USE_TREE_CHARS_RE.match(collapsed):
        return False
    return not USE_TREE_PROSE_RE.search(collapsed)


def _scan_use_bindings(
    src: str, local_roots: frozenset[str], require_use_tree: bool
) -> set[str]:
    """Every foreign name bound by a `use` in `src` — see `foreign_use_names`."""
    names: set[str] = set()
    n = len(src)
    for m in USE_HEAD_RE.finditer(src):
        depth, j = 0, m.end()
        while j < n:
            c = src[j]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth < 0:
                    break
            elif c == ";" and depth == 0:
                break
            j += 1
        tree = src[m.end() : j]
        if require_use_tree and not _looks_like_use_tree(tree):
            continue
        root = tree.lstrip().lstrip(":").split("::")[0].split("{")[0].strip()
        if not root or root in local_roots:
            continue
        names |= _use_bound_names(tree)
    return names


def module_path_segments(path_label: str) -> list[str]:
    """The Rust module path implied by a file's location under `core/src/`.

    `core/src/unlock/device_file.rs` -> `["unlock", "device_file"]`;
    `core/src/unlock/mod.rs` -> `["unlock"]` (a `mod.rs` names its PARENT
    module, not a `mod` submodule of itself); `core/src/error.rs` ->
    `["error"]`. Returns `[]` for anything outside `core/src/` (e.g. a
    `--self-test` control, which has no real file path at all).
    """
    p = Path(path_label)
    try:
        rel = p.relative_to(Path("core") / "src")
    except ValueError:
        return []
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "mod":
        parts = parts[:-1]
    return parts
