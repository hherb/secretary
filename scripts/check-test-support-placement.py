#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
r"""Assert the bridge's `test-support` feature is enabled ONLY from a
[dev-dependencies] section (#500).

WHY THIS EXISTS
---------------
`Detail::for_test` (`ffi/secretary-ffi-bridge/src/error/detail.rs`) can mint
a `Detail` from a runtime String. It is absent from non-test builds ONLY
because resolver v2 declines to unify a DEV-dependency's requested features
into them. Enabling `test-support` from anywhere else — a normal
`[dependencies]`/`[build-dependencies]` entry, a `[workspace.dependencies]`
entry, a `[target.*.dependencies]` entry, or a Cargo feature ALIAS that
transitively enables it — puts the hatch into the shipped artifact, and
nothing else in CI would notice.

REWRITE HISTORY (#500 review: the tomllib rewrite)
---------------------------------------
The original guard was a line-based `awk` matcher over `find | Cargo.toml`.
An independent reviewer found three Important-severity bypasses, every one
of which still returns "OK" while placing `for_test` in `cargo build
--release`: I1 (line-based matching breaks on a multi-line `features` array
and an indented `[dependencies]` header), I2 (`default = ["test-support"]`
in `[features]` was never matched, and the same blind spot let a dependent
forward the feature via `"<crate>/test-support"`), I3 (a nonexistent scan
root silently contributed zero manifests and the script still printed "OK"
with exit 0), M7 (run from the repo root, `find .` swept in every sibling
`.worktrees/` checkout). Fixed by replacing the line-based matcher with
`tomllib` (I1), adding explicit `[features]`-table checks (I2), counting
manifests and failing closed on zero (I3), and scanning an explicit,
hardcoded root list (M7).

MISSING ROOTS AND FEATURE ALIASES — two more Important findings, same reviewer
------------------------------------------------------------------------
Finding A (I3 was only half closed, and the tomllib rewrite WIDENED it):
`iter_manifests` silently skipped any root that did not exist, and the
zero-manifest check only fired when EVERY root came up empty. The old
single-root script turned a missing root into a hard zero-manifest fail;
the tomllib rewrite's SEVEN hardcoded roots meant six could vanish (e.g. a
directory rename) while the seventh still contributed manifests, so the
guard read "OK" with most of the workspace silently unscanned:

    $ uv run scripts/check-test-support-placement.py ./NO_SUCH_ROOT ./clean
    test-support placement: OK (1 manifests scanned)      rc=0

Fixed: `find_missing_roots` is now checked FIRST and INDEPENDENTLY of the
manifest count — any nonexistent root is named individually and is always a
failure, whether or not other roots still contribute manifests. The
all-roots-zero check is kept as a second, independent failure mode.

Finding B (the guard matched a NAME, so a Cargo feature ALIAS defeated it —
the same root cause as I2, one level up the alias chain): `test-support`
could be re-exposed under any name via Cargo's ordinary feature-alias
mechanism, with the guard never noticing because it only ever compared
literal strings against the literal name `test-support`:

    # (a) one line in the bridge's own manifest, no consumer needed
    [features]
    default = ["hatch"]
    hatch = ["test-support"]

    # (b) a consumer requesting the alias from a normal dependency
    [dependencies]
    secretary-ffi-bridge = { path = "...", features = ["hatch"] }

Fixed: `build_feature_graph` computes, over EVERY scanned manifest
simultaneously, the fixed-point closure of which `[features]` keys
transitively reach `test-support` — via a direct listing, a same-crate
bare-name reference to an already-reached feature, or a `<crate>/<feature>`
forwarding reference into another crate's own closure. The closure is
monotonic (a feature is only ever ADDED to a reachable set, never removed),
so the fixed point always exists and the iteration always terminates
without separate cycle bookkeeping — `a = ["b"], b = ["a"]` simply never
grows past empty unless one of them also reaches `test-support` some other
way. The three call sites that used to compare against the literal string
`"test-support"` (the `default` check, the dependency-edge `features = [...]`
check, and the cross-crate forwarding check) now consult this closure
instead, so an alias is exactly as visible as the literal name.

Finding C (Minor, fixed): `ffi/secretary-ffi-bridge/Cargo.toml`'s
`[features]` comment pointed at the now-deleted `.sh` script; repointed at
this `.py` file in the same commit as this rewrite.

Finding D (Minor, fixed): `--self-test` used to print the real guard's own
"DENIED: zero Cargo.toml manifests scanned" line to stdout while probing
the I3 sub-check, immediately above its own "self-test: OK" line — in a CI
log that reads as a failure sitting right next to a pass. Internal
self-test probes that expect the guard to FAIL now run with stdout
captured (see `_quiet_scan_rc`), and only replay the capture if the
sub-check's own assertion fails, so a passing self-test's transcript is
just the self-test's own PASS/FAIL lines.

DUPLICATE NAMES AND RENAMES — two more Important findings; both are the
closure keying on the WRONG THING, at opposite ends of a dependency edge
------------------------------------------------------------------------
R1 (a REGRESSION the alias fix introduced). The tomllib rewrite checked
`default = [...]` with a per-manifest literal compare. The alias fix routed that
check through the new GLOBAL closure map, which was keyed on
`[package].name` and merged every same-named manifest's `[features]` table
with last-writer-wins (`table[fname] = ...`). A second scanned manifest
declaring the SAME package name and REDECLARING the feature therefore
ERASED the first one's definition:

    # aa_bridge/Cargo.toml            # zz_shadow/Cargo.toml
    [package]                         [package]
    name = "secretary-ffi-bridge"     name = "secretary-ffi-bridge"
    [features]                        [features]
    default = ["test-support"]        default = []
    test-support = []

    alias fix: OK (2 manifests scanned)   rc=0      <-- hatch ships

Order-dependent (denies if the shadow sorts first, passes if it sorts
last), and exploitable in-tree: scan roots are walked in `DEFAULT_ROOTS`
order, non-workspace-members ARE scanned (`core/fuzz` is one), so a shadow
manifest parked under the workspace `exclude` list keeps `cargo build
--release --workspace` green. It also bit as a FALSE POSITIVE — in the
order that did deny, BOTH manifests were flagged, including the innocent
one.

Fixed on two independent axes, deliberately belt-and-braces because either
one alone leaves a residue:

  1. The closure is now keyed by MANIFEST PATH. Nothing merges, so nothing
     can be erased, and the `default` check consults the reaches-set of the
     manifest it is reporting on — which also ends the mis-attribution.
     Cross-crate lookups (a dependency edge, a `<crate>/<feature>` forward)
     resolve a NAME rather than a path, so for those the guard takes the
     UNION over every manifest declaring that name: fail-closed, since a
     shadow that redeclares an alias as empty must not be able to mask a
     sibling that defines it as reaching (that is R1 again, one level out —
     see the `r1_dup_name_shadow_cross_crate` control).
  2. A duplicate `[package].name` among the scanned manifests is ITSELF
     denied. FAIL-CLOSED was chosen over silently unioning: with two
     manifests claiming one crate name the guard cannot tell which of them
     a dependency edge resolves to, and Cargo cannot either within one
     workspace. The real tree has eleven manifests and eleven distinct
     names (one virtual root with no `[package]`), so this denies a shape
     that does not legitimately occur here. Union (1) still runs, so the
     closure stays correct even if a future allowlist ever exempts a
     duplicate.

R2 (dependency RENAMING evades the closure). Cargo dependency
edges and `dep/feat` forwarding strings key on the DEPENDENCY KEY, which
`package = "..."` renames. The closure keyed on `[package].name`, so both
of these passed:

    mybridge = { path = "...", package = "secretary-ffi-bridge",
                 features = ["hatch"] }
    x = ["mybridge/hatch"]        # in a [features] table

Fixed: `build_rename_map` reads `package = "..."` out of EVERY dependency
table in a manifest (dev included — this is name RESOLUTION, not a policy
decision about which section is sanctioned) and `resolve_dep_names`
resolves a dependency key to its candidate package names before any lookup
into the closure. The key itself always stays in the candidate set, so an
alias that shadows a real crate name is checked BOTH ways (fail-closed).

Self-found while fixing R1: making a duplicate `[package].name` a DENIAL
introduced a false positive of its own, because `iter_manifests` had no
reason to de-duplicate before. Two OVERLAPPING scan roots (`… core
core/fuzz`) read one manifest twice, which then read as two manifests
declaring the same package name. `iter_manifests` now de-duplicates by
resolved path; the `overlapping-root` self-test sub-check pins it, and
mutation M17 confirms that sub-check is not vacuous.

LIMITS (stated precisely, because the most repeated review
finding on this branch was documentation claiming more than the code does)
------------------------------------------------------------------------
  - Directory symlinks are never FOLLOWED, but since #514 none is skipped
    in silence either. One whose real path the walk reaches anyway is
    skipped; any other (outside every root, or into a skipped `target`
    build dir) is a `DENIED:` line, as is a directory that cannot be listed
    (`find_discovery_gaps`). Until #514 `Path.rglob` dropped all of these
    silently. A workspace MEMBER behind such a link was already denied by
    `find_unscanned_workspace_members`; a non-member manifest was not.
  - A directory named `target` is skipped only when it sits beside a
    `Cargo.toml` and holds none of its own (`_is_build_dir`, #514). A
    non-crate `target` directory beside a manifest, with crates nested
    deeper inside it, is still skipped. Until #514 ANY path component
    named `target` was.
  - The scan reads MANIFESTS, not `cargo metadata`. A feature enabled by a
    manifest OUTSIDE `DEFAULT_ROOTS` (a path dependency pointing out of the
    repo, a `[patch]` redirect, a git dependency) is not seen. The roots
    are the trust boundary; `find_missing_roots` is what keeps them honest.
  - `[workspace.dependencies]` is treated as non-dev. Cargo has no
    `[workspace.dev-dependencies]`, so an entry there that ONLY a
    `[dev-dependencies] foo.workspace = true` inherits would be a false
    positive. Deliberate, fail-closed, unchanged since the tomllib rewrite.
  - Feature values are matched as TEXT. Cargo's `dep:` activation prefix
    carries no feature name and is ignored; a future syntax the guard does
    not know would be read as an ordinary bare name.

LAYOUT (#506)
-------------
This file was 1810 lines; it is now the entry point alone, and the code is
the `placement_guard/` package beside it — a verbatim move, module by
module (`config`, `roots`, `graph`, `rules`, `scan`, `controls/`,
`selftest`; the package docstring says which holds what). Four
definitions are NOT verbatim: `REPO_ROOT`, re-anchored one parent further
up because `config.py` sits one directory deeper; `scan` and
`run_real_scan`, for the behaviour change below; and `self_test`, which
gained that change's two sub-checks and counts `Control(` entries across
`controls/*.py` rather than in `__file__`. "This file" in the moved
messages and docstrings means this guard as a whole. The invocation below
is unchanged, so `test.yml` and `ci_wiring`'s required-step table are too.
Every name this docstring cites still exists under the same name.
One behaviour change rode along: a manifest that cannot be READ (an
OSError, or bytes that are not UTF-8) is now a `DENIED:` line naming the
exception, where it used to escape as a traceback — the one path in this
guard that failed closed by crashing rather than by reporting.

USAGE
-----
    uv run scripts/check-test-support-placement.py              # real scan
    uv run scripts/check-test-support-placement.py --self-test  # controls
    uv run scripts/check-test-support-placement.py <root> ...   # custom roots
"""

from __future__ import annotations

import sys
from pathlib import Path

# Running this file as a script puts its own directory on `sys.path[0]`,
# which is what makes `placement_guard` importable; this line makes that
# true for any other loader too (the sibling payload guard's entry point
# needed it for `importlib.util.spec_from_file_location`).
sys.path.insert(0, str(Path(__file__).resolve().parent))

from placement_guard.config import DEFAULT_ROOTS  # noqa: E402
from placement_guard.scan import run_real_scan  # noqa: E402
from placement_guard.selftest import self_test  # noqa: E402


def main(argv: list[str]) -> int:
    if argv[:1] == ["--self-test"]:
        return self_test()
    roots = [Path(p) for p in argv] if argv else DEFAULT_ROOTS
    return run_real_scan(roots)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
