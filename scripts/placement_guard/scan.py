"""`scan()` over any manifest set, and the real-tree `run_real_scan()`."""

from __future__ import annotations

import contextlib
import io
import tomllib
from pathlib import Path

from .graph import build_feature_graph, build_workspace_rename_map
from .roots import (
    find_empty_roots,
    find_escaping_symlinks,
    find_missing_roots,
    iter_manifests,
)
from .rules import (
    find_dependency_violations,
    find_duplicate_package_names,
    find_feature_liveness_violations,
    find_feature_table_violations,
    find_resolver_violations,
    find_unscanned_workspace_members,
)

# What reading a manifest can raise besides a TOML syntax error (#506): an
# OSError (unreadable, or a DIRECTORY named `Cargo.toml`, which `iter_manifests`
# returns) and a UnicodeDecodeError (Cargo manifests are UTF-8). Both used
# to escape as a traceback — fail-closed, but the one path in this guard
# that failed by crashing instead of by a `DENIED:` line.
UNREADABLE = (OSError, UnicodeDecodeError)


def read_manifest(manifest: Path) -> dict:
    """Parse one manifest. Raises `tomllib.TOMLDecodeError` or `UNREADABLE`."""
    return tomllib.loads(manifest.read_text(encoding="utf-8"))


def scan(roots: list[Path]) -> tuple[list[str], int, list[Path]]:
    """Return (violations, manifest_count, missing_roots) over `roots`."""
    missing = find_missing_roots(roots)
    manifest_paths = iter_manifests(roots)

    parsed: list[tuple[Path, dict]] = []
    violations: list[str] = []
    for manifest in manifest_paths:
        try:
            data = read_manifest(manifest)
        except tomllib.TOMLDecodeError as exc:
            violations.append(
                f"{manifest}: TOML PARSE ERROR — {exc}; an unparseable manifest "
                f"is unscannable, which must never read as clean"
            )
            continue
        except UNREADABLE as exc:
            violations.append(
                f"{manifest}: UNREADABLE MANIFEST — {type(exc).__name__}: {exc}; "
                f"a manifest that cannot be read is unscannable, which must "
                f"never read as clean"
            )
            continue
        parsed.append((manifest, data))

    # #515 C2: workspace-level `package = "..."` renames are repo-global,
    # so they must be resolved BEFORE any per-manifest rename map is built.
    inherited = build_workspace_rename_map(parsed)

    reaches_by_manifest, reaches_by_name = build_feature_graph(parsed, inherited)
    violations.extend(find_duplicate_package_names(parsed))
    violations.extend(find_resolver_violations(parsed))
    violations.extend(find_unscanned_workspace_members(parsed, manifest_paths))
    violations.extend(find_escaping_symlinks(roots))

    for manifest, data in parsed:
        label = str(manifest)
        violations.extend(
            find_dependency_violations(data, label, reaches_by_name, inherited)
        )
        violations.extend(
            find_feature_table_violations(
                data, label, reaches_by_manifest[manifest], reaches_by_name, inherited
            )
        )

    return violations, len(manifest_paths), missing


def run_real_scan(roots: list[Path]) -> int:
    violations, count, missing = scan(roots)
    fail = False

    # #500 Finding A: a missing root is ALWAYS a failure, named individually
    # — independent of whether other roots still contributed manifests.
    if missing:
        for m in missing:
            print(f"DENIED: scan root does not exist: {m} — a moved or "
                  f"renamed directory must not silently drop coverage")
        fail = True

    # #500 I3: a scan that contributed zero manifests overall must FAIL,
    # not report "OK" — kept as an independent check from the one above
    # (every root can individually exist yet contain no Cargo.toml).
    if count == 0:
        print("DENIED: zero Cargo.toml manifests scanned — scan root(s) moved "
              "or are wrong; a guard that finds nothing is indistinguishable "
              "from a guard that isn't running.")
        fail = True

    # #515: two assertions about the REAL TREE rather than about an
    # arbitrary manifest set, so they live here and not in `scan()` — a
    # synthetic control fixture legitimately has neither a live
    # `test-support` feature nor a fully-populated root list, and firing on
    # those would make every control fixture unwritable. Each is pinned by
    # a standalone self-test check instead of by a corpus control.
    parsed_real: list[tuple[Path, dict]] = []
    for manifest in iter_manifests(roots):
        try:
            parsed_real.append((manifest, read_manifest(manifest)))
        except (tomllib.TOMLDecodeError, *UNREADABLE):
            continue  # already reported as a violation by `scan`
    real_only = find_feature_liveness_violations(parsed_real)
    real_only += find_empty_roots(roots, iter_manifests(roots))

    if violations or real_only:
        for v in violations + real_only:
            print(f"DENIED: {v}")
        fail = True

    if fail:
        return 1
    print(f"test-support placement: OK ({count} manifests scanned)")
    return 0


def _quiet_scan_rc(roots: list[Path]) -> tuple[int, str]:
    """Run `run_real_scan` with stdout captured, returning (rc, captured).

    Used by `--self-test`'s sub-checks that deliberately trigger a FAILURE
    to prove the guard notices — their own "DENIED: ..." output is not
    something that should appear in a passing self-test's transcript
    (#500 Finding D). Callers print the capture only when the assertion
    they were probing for itself fails, so a genuine bug is still visible.
    """
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = run_real_scan(roots)
    return rc, buf.getvalue()
