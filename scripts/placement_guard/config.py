"""The guarded feature, the dependency-section tuples, and the scan roots."""

from __future__ import annotations

from pathlib import Path

FEATURE = "test-support"

# Appended to every PLACEMENT violation. Structural violations (a TOML parse
# error, a duplicate package name) carry their own explanation instead, so
# the remedy clause is attached at the message site rather than blanket-
# applied when printing.
REMEDY = f"— '{FEATURE}' may only be enabled from [dev-dependencies]"

# Sections where declaring `features = [..., "test-support", ...]` (or an
# ALIAS that reaches it — see `build_feature_graph`) on a dependency puts
# the hatch into a non-test build. `dev-dependencies` (and
# `target.*.dev-dependencies`) are deliberately ABSENT from this set — that
# is the one sanctioned place to enable the feature.
DENIED_DEP_SECTIONS = ("dependencies", "build-dependencies")

# Every dependency-table kind, dev included. Used ONLY for name resolution
# (`build_rename_map`) — reading a `package = "..."` rename out of a
# dev-dependency is not a policy statement about that section, it is how the
# guard learns what `mybridge/hatch` refers to. Violations are still filtered
# to `DENIED_DEP_SECTIONS`.
ALL_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")

# Explicit, hardcoded scan roots (#500 M7) — never the ambient repo root.
# Every workspace member Cargo.toml lives under one of these directories
# (verified against the `[workspace] members` list in the root Cargo.toml);
# `.worktrees/` and `.claude/worktrees/` are siblings of these, not children,
# so an `rglob` rooted here never reaches them.
#
# This file is `scripts/placement_guard/config.py`, so the repo root is
# THREE parents up (#506). Anchoring it one level short would not fail
# open — every root would be missing and `find_missing_roots` would deny —
# but the real scan would then police nothing.
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_ROOTS = [
    REPO_ROOT / "Cargo.toml",
    REPO_ROOT / "core",
    REPO_ROOT / "cli",
    REPO_ROOT / "desktop",
    REPO_ROOT / "ffi",
    REPO_ROOT / "browser",
    REPO_ROOT / "test-utils",
]
