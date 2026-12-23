"""Declaration discovery for the error-payload hygiene guard (#474, #480, #486).

Moved out of the former single-file `scripts/check-error-payload-hygiene.py` in
#486 (task 3). Everything here answers "what thiserror enums / structs, type
aliases, and consts does this guard know about" -- the tree-global facts
`is_data_free` (`payload_guard.types`) and the scan passes in the entry point
classify fields against. Read the entry point's module docstring first for
the WHY.

Four groups moved out verbatim, each to a module below this one: "what does a
file `use` from outside the crate" to `payload_guard.use_tree` (#495; the
guard's one credit-WITHDRAWAL pass, opposite failure direction), and in #874
the `#[cfg(test)]` / non-module span machinery to `payload_guard.scopes`,
type-alias and `const` discovery to `payload_guard.alias_const`, and the
`Detail` / `GatedDetail` decoys to `payload_guard.decoys`.

Two names below (`ERROR_ATTR_RE`, `STRUCT_RE`) are not part of this module's
own "discovery" vocabulary and are not literally what task 3's brief listed
as this module's exports. They were pulled in anyway, verbatim, because
`discover_error_struct_declarations` needs them, and Python resolves a
function's free variables against ITS OWN module's globals, not its
caller's -- so once that function moved here, its dependencies had to move
with it. `rules/e1.py`'s `scan_source` (#486 task 4) is the only outside
consumer, and imports them back from here; the reverse direction is not
possible, since `discovery.py` sits below `rules/*` in this package's
dependency order (`config` -> `lexer`, `parsing` -> `types`, `use_tree`,
`scopes` -> `alias_const`, `decoys` -> `discovery` -> `rules/*` -> `scan`).

Task 3 pulled in `skip_attributes` and `split_top_level` for the same reason;
task 4 moved both on to `payload_guard.parsing`, because rule modules need
them too (`rules/e1.py`, `rules/e2.py`) and importing them from HERE would
invert the layering. This module imports `skip_attributes` back from there.
"""

from __future__ import annotations

import re

from payload_guard.alias_const import (
    find_const_shadows, find_consts, find_type_aliases, resolve_consts,
)
from payload_guard.lexer import balanced_braces, balanced_slice, discovery_view
from payload_guard.parsing import skip_attributes
from payload_guard.scopes import (
    _inside, cfg_test_spans, discovery_cfg_test_spans_strict, non_module_block_spans,
)
from payload_guard.use_tree import module_path_segments


# `enum Name` — used only to find enum bodies for `discover_declarations`;
# whether it's actually thiserror-derived is decided by whether its body
# contains `#[error(`, not by this regex.
ENUM_RE = re.compile(r"\benum\s+([A-Za-z_][A-Za-z0-9_]*)")


def discover_declarations(
    raw: str, path_label: str | None = None
) -> tuple[frozenset[str], dict[str, str], list[str], frozenset[str]]:
    """Four textual facts this guard can prove about a chunk of Rust source
    without a real parser — the tier-2/3/4 inputs `is_data_free` and
    `scan_source`'s placeholder resolution need.

    1. Which `enum`s it defines that are THEMSELVES scanned by this guard,
       i.e. contain at least one `#[error(...)]` attribute in their body. A
       field naming one of these is data-free BY RECURSION (see THE RULE in
       the module docstring) — this guard will already fail at that enum's
       own definition if any of ITS variants interpolates a non-data-free
       field, so re-flagging the forward adds no signal, only allowlist
       noise the approved design explicitly wants to avoid.
    2. Which `type X = Y;` aliases it declares, one level deep. Declarations
       found inside a NON-MODULE block (a trait's or an `impl`'s associated
       type, an alias local to a `fn` body) are excluded — see
       `find_type_aliases` / `non_module_block_spans`.
    3. Which module-scope `const NAME: Type = value;` declarations it has,
       one entry per declaration — see `find_consts` for why `static` is
       deliberately excluded, why non-module scopes and `#[cfg(test)]` items
       are excluded, and `resolve_consts` for the collision-drop the repeats
       feed.
    4. Which bare names DISQUALIFY themselves from (3) — every `static`, and
       every `const` in an excluded scope. See `find_const_shadows`.

    EVERY one of these runs over `discovery_view(raw)`, in which string
    literal CONTENTS are blanked as well as comments. Text inside an
    `#[error("...")]` message is not a declaration, and treating it as one
    let an author self-authorise their own placeholder from inside the very
    message under test — see `discovery_view` and `lex_spans`.

    For each discovered enum/alias name, three spellings are registered so a
    reference site is recognised regardless of how it's qualified: the bare
    name (works for a same-module or `use`-imported reference, and is the
    ONLY spelling available when `path_label` is `None`, e.g. a self-test
    control that defines-and-uses a nested type in one string); the
    immediate parent module segment (`device_file::DeviceFileError` — the
    relative sibling-module spelling this codebase actually uses); and the
    full `crate::`-rooted path (`crate::unlock::UnlockError`). This is NOT a
    `use`-import resolver (see LIMITS): a bare or aliased reference to a
    type from OUTSIDE `core/src/**` is never registered here, so
    `std::io::Error` cannot collide with a same-named local type UNLESS the
    reference site itself drops the `std::` qualification down to a bare
    name that happens to match a local one — an acknowledged, narrow
    residual risk, not something this function tries to close.

    `const` names are registered BARE ONLY (see `find_consts`) — no
    qualified spellings, since a format-string capture can never be
    qualified.

    `run_real_scan` aggregates the RESULT of this function across every file
    under `core/src/**` — see that function's docstring for how a bare-name
    alias or `const` COLLISION across files is dropped rather than resolved,
    and why `local_error_enums` does not need the same treatment. Per-file
    `use`-shadowing is applied separately, at scan time — see
    `foreign_use_names`.
    """
    src = discovery_view(raw)
    segments = module_path_segments(path_label) if path_label else []
    # ONE exclusion set for ALL THREE registries. Round 4 applied the
    # `#[cfg(test)]` half to consts only, which left the enum and alias
    # registries able to be vouched for by test-only code: a
    # `#[cfg(test)] mod tests { enum ZzShared { #[error("code {0}")] A(u32) } }`
    # registered `ZzShared` tree-wide, and a SHIPPED `pub struct ZzShared {
    # pub raw: String }` in another file then rode on it. A test-only
    # declaration is not part of the shipped crate and must not vouch for
    # anything a shipped `#[error("...")]` renders — that is a property of the
    # DECLARATION, not of which registry happens to hold it.
    excluded = non_module_block_spans(src) + cfg_test_spans(src)

    def spellings(name: str) -> list[str]:
        out = [name]
        if segments:
            out.append(f"{segments[-1]}::{name}")
            out.append("crate::" + "::".join(segments) + f"::{name}")
        return out

    local_error_enums: set[str] = set()
    for m in ENUM_RE.finditer(src):
        if _inside(m.start(), excluded):
            continue
        name = m.group(1)
        brace = src.find("{", m.end())
        if brace == -1:
            continue
        body, _ = balanced_braces(src[brace:])
        if "#[error(" in body:
            local_error_enums.update(spellings(name))

    aliases: dict[str, str] = {}
    for alias_name, rhs in find_type_aliases(src, excluded).items():
        for spelling in spellings(alias_name):
            aliases[spelling] = rhs

    consts = find_consts(src, excluded)
    const_shadows = find_const_shadows(src, excluded)

    return frozenset(local_error_enums), aliases, consts, frozenset(const_shadows)


def enclosing_enum_names(raw: str) -> list[tuple[int, int, str]]:
    """`[(body_start, body_end, enum_name)]` for every `enum NAME { ... }`
    body span in `raw` (#480 review finding 2).

    Recovers the OWNING enum's name for a variant `scan_source` locates via
    `VARIANT_RE`, so rule E2's allowlist key can include it —
    `SettingsWarning::Corrupt` and `SettingsParseError::Corrupt` are the
    LIVE instance of two DIFFERENT types sharing a same-named,
    same-shaped variant, and collided on the bare key `Corrupt { ... }`
    before this existed: one allowlist entry would have silenced both,
    exactly the cross-exemption failure the whole-attribute key convention
    exists to prevent (see `scan_source`'s `key_text` comment).

    Computed over the DISCOVERY VIEW (`discovery_view(raw)`, comments AND
    string contents blanked) rather than `strip_comments` — the same
    self-authorisation concern `discover_declarations`'s own `ENUM_RE` walk
    guards against (P22): an `#[error("... enum Fake { ... } ...")]`
    message must not be read as a real enum declaration. Character offsets
    are valid against ANY of this module's views regardless
    (`check_view_invariants` pins that every view preserves length and line
    count), so the spans this returns are directly usable against
    `scan_source`'s own `strip_comments`-based `m.start()` positions.

    A WRONG owner name here can only ever produce a MISLEADING allowlist
    key — unlike `local_error_enums` (tier 2), this registry grants no
    safety credit; `is_bridge_field_safe` never consults it. The
    discovery-view choice is therefore belt-and-braces, not a soundness
    requirement, but it costs nothing and keeps the key accurate.
    """
    view = discovery_view(raw)
    spans: list[tuple[int, int, str]] = []
    for m in ENUM_RE.finditer(view):
        brace = view.find("{", m.end())
        if brace == -1:
            continue
        body, _ = balanced_braces(view[brace:])
        spans.append((brace, brace + len(body), m.group(1)))
    return spans


def _owning_enum_name(spans: list[tuple[int, int, str]], pos: int) -> str | None:
    """The name of the enum span containing `pos`, or `None` if `pos` is not
    inside any (a struct-shaped error, whose `STRUCT_RE` match already
    carries its own name — no owner lookup needed). Rust does not allow one
    `enum` to be declared inside another's body, so `pos` is inside at most
    one span; the first (only) match wins."""
    for start, end, name in spans:
        if start <= pos < end:
            return name
    return None


# Needed by `discover_error_struct_declarations` below (#486 task 3: moved
# here verbatim because it moved). `STRUCT_RE`, defined just below, stays
# here for the same reason. Only `rules/e1.py`'s `scan_source` imports these
# two back (#486 task 4) — `_bridge_plain_enum_variant_findings`
# (`rules/e2.py`) does not use either; it uses `skip_attributes` /
# `split_top_level` instead, which moved to `payload_guard.parsing` in the
# same task (see this module's own docstring for why).
ERROR_ATTR_RE = re.compile(r"#\[error\(", re.MULTILINE)

# A `thiserror` error can also be a STRUCT — one shape, not an enum with
# variants — with `#[error("...")]` attached directly to `pub struct Name {
# ... }` / `pub struct Name(...);` rather than to a variant. Not used in
# `core/src` today, but nothing in the language prevents it.
STRUCT_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)")


def discover_error_struct_declarations(raw: str) -> list[tuple[str, int, int]]:
    """`[(name, attr_start, decl_end)]` for every `#[error("...")]`-
    decorated STRUCT (thiserror's other error shape — the attribute
    decorates the struct declaration ITSELF, not a variant inside a body)
    in `raw`. `attr_start`/`decl_end` are character offsets spanning from
    the `#[error(` attribute through the END OF THE STRUCT'S NAME.

    `discover_declarations`'s `local_error_enums` tier does not see these —
    it only walks `ENUM_RE` bodies. This is a second, narrow pass reusing
    the exact `#[error(` + `STRUCT_RE` recognition `scan_source` itself
    performs. `discovery_cfg_test_spans` excludes a match starting inside a
    `#[cfg(test)]`-gated item — a test-only thiserror struct must not vouch
    for a SHIPPED plain struct sharing its name.

    RUNS OVER THE DISCOVERY VIEW (comments AND string contents blanked).
    ONE walk feeds TWO consumers with DIFFERENT keying needs (#480 review
    round 2, NEW-1), and the two need different things from the view:

    - `scan_bridge_plain_declarations`'s "already swept" struct check wants
      POSITIONS. A bare-name registry there was proven fail-open by two
      rustc-verified witnesses: (a) two DIFFERENT structs sharing a bare
      name in different modules — `mod a`'s real thiserror `DupError`
      incorrectly vouched for `mod b`'s real, DIFFERENT, plain `DupError`,
      letting its `leak: String` field escape; (b) self-authorisation — an
      `#[error("x")] pub struct LeakError {}` written INSIDE a raw-string
      `const`'s VALUE. Positions alone close BOTH, so this consumer does
      not depend on which view discovers the declaration.
    - `scanned_error_type_names` (rule E4, via `discover_error_struct_names`
      below) wants bare NAMES, and a name registry IS spoofable by witness
      (b): the fake declaration's NAME is indistinguishable from a real
      one's once the position is discarded, so an author could authorise
      `impl GatedDetail for crate::x::LeakError` from inside a string
      literal. Task 2 flagged this as an inert residual because E4 had no
      consumer yet; E4 now has one, so the walk moved to `discovery_view`,
      where a declaration written inside a literal simply is not there.
      `BP19` pins it.

    Blanking string contents can only ever REMOVE a declaration from this
    registry, and both consumers fail closed on a missing entry: the sweep
    consumer double-reports a struct (noise), and E4 denies an impl
    (finding). There is no direction in which the narrower view grants
    anything.

    One walk means both consumers see the identical set of REAL
    declarations, rather than two independently-maintained (and
    independently-buggable) scans of the same shape — the #475 lesson
    this file's own docstring already cites for `is_comment_line`.

    The span ENDS AT THE STRUCT NAME, not at end-of-line: two declarations
    written on ONE line (`#[error("x")] pub struct AError { .. } pub struct
    BError { .. }`) would otherwise put the SECOND one inside the FIRST's
    "already swept" span, silently exempting it from the sweep. `BP22`
    pins it.
    """
    src = discovery_view(raw)
    # STRICT: this exclusion removes a candidate from being SWEPT (#496).
    excluded = discovery_cfg_test_spans_strict(raw)
    out: list[tuple[str, int, int]] = []
    for m in ERROR_ATTR_RE.finditer(src):
        if _inside(m.start(), excluded):
            continue
        _, after = balanced_slice(src, m.end() - 1)
        tail_raw = src[after:]
        if tail_raw.lstrip().startswith("]"):
            close_off = tail_raw.find("]") + 1
            tail = tail_raw[close_off:]
            tail_start = after + close_off
        else:
            tail = tail_raw
            tail_start = after
        skipped = skip_attributes(tail)
        skipped_start = tail_start + (len(tail) - len(skipped))
        line_start = 0
        for line in skipped.splitlines(keepends=True):
            if line.strip():
                sm = STRUCT_RE.match(line)
                if sm:
                    line_abs_start = skipped_start + line_start
                    out.append((sm.group(1), m.start(), line_abs_start + sm.end()))
                break
            line_start += len(line)
    return out


def discover_error_struct_names(raw: str) -> frozenset[str]:
    """Bare names of every `#[error("...")]`-decorated STRUCT in `raw` —
    feeds `scanned_error_type_names` (rule E4's registry — see
    `discover_scanned_error_type_names`) alongside the bare spellings of
    `local_error_enums`. See `discover_error_struct_declarations`, this
    function's shared producer, for the position-vs-name keying rationale
    and for why that producer moved to the DISCOVERY VIEW once this
    NAME-only projection acquired a security-relevant consumer.
    """
    return frozenset(name for name, _, _ in discover_error_struct_declarations(raw))


def _discover_tier_inputs(
    sources: list[tuple[str, str]],
) -> tuple[frozenset[str], dict[str, str], frozenset[str], frozenset[str]]:
    """`run_real_scan`'s Pass 1, factored out so it can run ONCE PER SCAN
    ROOT (#480): discover every thiserror enum, type alias, and const across
    THE WHOLE `sources` list before classifying anything — a field in
    vault/mod.rs can reference an enum defined in vault/record.rs, and a
    format string in vault/block/error.rs can capture a const imported from
    crypto/kem.rs, so a per-file-only discovery pass would miss the
    cross-file case entirely.

    Aliases are aggregated defensively: a bare (or qualified) spelling that
    resolves to DIFFERENT right-hand sides in different files is a name
    COLLISION, not one alias, and a plain last-write-wins dict.update merge
    means an unrelated, later-sorted file adding e.g. `type Foo = [u8; 16];`
    can silently launder an EXISTING, unsafe `type Foo = String;` defined
    elsewhere into a pass — proven live in review. A colliding spelling is
    dropped from the RESOLVABLE set (the returned `aliases` dict) entirely,
    so a TIER-3 lookup against it default-denies instead of guessing which
    definition was "real."

    The 4th return value, `alias_candidate_names`, is the RAW spelling set
    BEFORE that collision-drop — every name EVER seen as a `type X = Y;`
    LHS anywhere in `sources`, resolved or not (#500 fix round 2, review
    finding "Important 1"). This is deliberately NOT the same set as
    `frozenset(aliases)`: collision-drop is fail-CLOSED for tier-3 credit
    (a dropped name loses a resolution, denying more) but was found to be
    fail-OPEN when the SAME resolved dict was reused as a gated-field-
    carve-out DENY trigger (`is_bridge_field_safe`'s alias-shadow check,
    #500 fix round 1) — a colliding name resolves to NOTHING, so "member of
    the resolved dict" stops meaning "shadowed" the moment a second,
    conflicting `type Detail = ...;` appears anywhere else in the root,
    silently un-denying the very spelling the collision makes LESS
    trustworthy, not more. Verified by execution: the fix-round-1 fixture
    alone produced 2 findings; adding a second bridge-root file containing
    only `type Detail = Vec<u8>;` took it to zero. A shadow claim is "this
    spelling means more than one thing here", which the RAW candidate set
    establishes regardless of collision; the RESOLVED dict answers a
    different question ("what does it unambiguously resolve to") that only
    tier-3 credit needs.

    `const` names get the SAME collision-drop, applied by `resolve_consts`
    over the flat cross-file declaration list: a bare spelling this guard
    saw declared more than once, or saw disqualified by a `static` /
    excluded-scope declaration anywhere, is not credited. An earlier round
    unioned them instead, on the argument that "a const's safety comes from
    the compiler, not its value." The premise is true; the conclusion does
    not follow, because the guard's operative claim is not "consts are
    safe" but "this placeholder RESOLVES TO a const" — a name-resolution
    claim a bare-name union does not establish. `static` is the concrete
    counter-witness (`find_const_shadows`), and it was reproduced
    end-to-end: a `static LEAKY_NAME: LazyLock<String>` capture that
    correctly denied on its own went silent the moment an unrelated,
    later-sorted file added `pub const LEAKY_NAME: usize = 16;`.

    `local_error_enums` still does NOT get the treatment, for the reason
    the LIMITS block records: it is a pure membership set, and any enum
    registered in it is by construction a real thiserror enum this guard
    scans, so two same-named local enums are both soundly "safe by
    recursion." Its bare-name risk is a FOREIGN collision, and that is
    handled per-file by `foreign_use_names` in Pass 2.

    CALLED ONCE PER ROOT (core, bridge) — never merged: a bridge-local alias
    or const must not vouch for a core field, or vice versa. Core's own
    call site passes exactly the same `sources` list it always has, so core
    findings stay byte-identical to before this function existed.
    """
    local_error_enum_names: set[str] = set()
    alias_candidates: dict[str, set[str]] = {}
    declared_consts: list[str] = []
    const_shadow_names: set[str] = set()
    for label, raw in sources:
        enums, file_aliases, file_consts, file_shadows = discover_declarations(
            raw, label
        )
        local_error_enum_names.update(enums)
        for spelling, rhs in file_aliases.items():
            alias_candidates.setdefault(spelling, set()).add(rhs)
        declared_consts.extend(file_consts)
        const_shadow_names.update(file_shadows)
    local_error_enums: frozenset[str] = frozenset(local_error_enum_names)
    aliases = {
        spelling: next(iter(rhs_set))
        for spelling, rhs_set in alias_candidates.items()
        if len(rhs_set) == 1
    }
    consts = resolve_consts(declared_consts, frozenset(const_shadow_names))
    alias_candidate_names = frozenset(alias_candidates) | _deny_polarity_alias_names(
        sources
    )
    return local_error_enums, aliases, consts, alias_candidate_names


def _deny_polarity_alias_names(
    sources: list[tuple[str, str]],
) -> frozenset[str]:
    """Alias spellings for the SHADOW (deny) use, under the STRICT cfg gate.

    #515 C4 — the #496 permissive-skip bug, on a consumer #496 did not
    reach. `alias_candidate_names` was harvested entirely from
    `discover_declarations`, whose exclusion list is
    `non_module_block_spans(src) + cfg_test_spans(src)` — the PERMISSIVE
    `CFG_TEST_RE`, which matches `\\btest\\b` anywhere and therefore also
    swallows `#[cfg(not(test))]` and every `#[cfg_attr(test, ...)]`.

    That is correct for a CREDIT registry, where an over-matched skip
    merely drops a credit (fail-closed). #500 then reused the same set with
    INVERTED polarity, as `run_real_scan`'s shadow trigger — and there an
    over-matched skip HIDES A SHADOW, which is fail-OPEN. Verified by
    execution: on a wrapper root,

        pub struct SecretHolder(pub std::string::String);
        #[cfg(not(test))]
        type String = SecretHolder;          // <- skipped by CFG_TEST_RE
        ...  Boom { detail: String },        // credited by E2's carve-out
        pub fn launder(detail: String) -> E { E::Boom { detail } }

    scanned with ZERO findings; deleting only the `#[cfg(not(test))]` line
    made the same file FAIL. `#[cfg_attr(test, allow(dead_code))]` behaved
    identically.

    Computed here as an INDEPENDENT second pass rather than by changing
    `discover_declarations`' own exclusion list, because that list is
    load-bearing for the credit registries in the opposite direction: making
    it strict there would start crediting `#[cfg(test)]` declarations, which
    is the fail-open mistake in mirror image. Two polarities, two spans —
    the same split `discover_local_detail_decoys` already draws.

    Unioned into the candidate set, never subtracted from it, so this can
    only ever ADD shadows: fail-closed by construction.
    """
    names: set[str] = set()
    for _label, raw in sources:
        view = discovery_view(raw)
        excluded = non_module_block_spans(view) + discovery_cfg_test_spans_strict(raw)
        names.update(find_type_aliases(view, excluded))
    return frozenset(names)


def discover_scanned_error_type_names(
    core_sources: list[tuple[str, str]],
    bridge_sources: list[tuple[str, str]],
    core_enums: frozenset[str],
    bridge_enums: frozenset[str],
) -> frozenset[str]:
    """Every `#[error]`-bearing ENUM or STRUCT name this guard scans, under
    EITHER root (#480) — the registry rule E4 uses to verify
    that an `impl GatedDetail for X` in `error/detail.rs` names a type this
    guard itself independently checks (X's last path segment must be a
    member): the same "safe by recursion" argument tier 2 of `is_data_free`
    already makes for a FIELD reference to a local error enum.

    ENUM names come from `core_enums` / `bridge_enums` — already computed by
    `_discover_tier_inputs` (`discover_declarations`'s `local_error_enums`
    tier) — filtered down to BARE spellings only: a qualified spelling like
    `crate::vault::VaultError` names the SAME type as `VaultError`, and this
    registry is meant to be checked against a bare LAST PATH SEGMENT, so the
    qualified duplicates add nothing. STRUCT names are NOT part of that
    tier at all (`discover_declarations` only walks `ENUM_RE` bodies) and
    come from `discover_error_struct_names` instead, run over every file
    under both roots.

    Consumed by rule E4 only (`scan_bridge_gated_detail_impls`), never by
    E1/E2/E3 — an impl's target is a TYPE, not a field, so none of the
    field-classification tiers ever look here.
    """
    names = {n for n in core_enums if "::" not in n}
    names |= {n for n in bridge_enums if "::" not in n}
    for _, raw in core_sources:
        names |= discover_error_struct_names(raw)
    for _, raw in bridge_sources:
        names |= discover_error_struct_names(raw)
    return frozenset(names)

