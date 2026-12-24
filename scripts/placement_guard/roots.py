"""Which manifests a set of scan roots reaches, and which roots are broken."""

from __future__ import annotations

import os
from pathlib import Path

from .config import REMEDY


def find_missing_roots(roots: list[Path]) -> list[Path]:
    """Roots that do not exist on disk (#500 Finding A).

    Checked independently of manifest count: a root that vanished (renamed
    directory, typo, moved crate) must fail EVEN IF other roots still
    contribute manifests — a partial scan reading "OK" is worse than an
    obviously-broken one, because nothing else in CI would notice the gap.
    """
    return [r for r in roots if not r.exists()]


MANIFEST = "Cargo.toml"


def _is_build_dir(path: Path) -> bool:
    """Is `path` Cargo's build directory, `<manifest dir>/target`?

    Anchored (#514): the old rule skipped ANY path component named `target`,
    which dropped a real subtree such as `crates/target/…`. Now only a
    `target` directory sitting beside a `Cargo.toml`, and holding none of its
    own (a crate named `target` does), is treated as build output.
    """
    return (
        path.name == "target"
        and os.path.lexists(path.parent / MANIFEST)
        and not os.path.lexists(path / MANIFEST)
    )


def _is_scanned(target: Path, inside: list[Path]) -> bool:
    """Does the walk reach `target` by its real path?

    True when `target` lies in a directory root and no directory between
    that root and `target` is a skipped build dir.
    """
    for root in inside:
        if target == root or root in target.parents:
            between = [target, *target.parents]
            between = between[: between.index(root)]
            return not any(_is_build_dir(p) for p in between)
    return False


def _walk(root: Path, inside: list[Path]) -> tuple[list[Path], list[str]]:
    """(manifests, discovery gaps) under directory `root`.

    `os.walk` never descends a directory symlink, as `rglob` never did. The
    difference is that each one is now LOOKED AT (#514): one whose real path
    the walk reaches anyway is skipped (following it could cycle), and any
    other is a gap, since following it would leave the trust boundary. A
    directory `os.walk` cannot list is a gap too, where `rglob` dropped it.
    """
    manifests: list[Path] = []
    gaps: list[str] = []

    def unlistable(exc: OSError) -> None:
        gaps.append(
            f"{exc.filename}: UNREADABLE DIRECTORY — {type(exc).__name__}: "
            f"{exc.strerror}; manifests under it would go unscanned"
        )

    for dirpath, dirnames, filenames in os.walk(root, onerror=unlistable):
        dirnames.sort()
        kept = []
        for name in dirnames:
            path = Path(dirpath) / name
            if name == MANIFEST:  # a DIRECTORY named Cargo.toml: denied as unreadable
                manifests.append(path)
            elif path.is_symlink():
                if not _is_scanned(path.resolve(), inside):
                    gaps.append(
                        f"{path}: SYMLINKED DIRECTORY leading to "
                        f"{path.resolve()}, which no scan root reaches — its "
                        f"manifests would go unscanned; replace it with a real "
                        f"directory or add its target as a scan root"
                    )
            elif not _is_build_dir(path):
                kept.append(name)
        dirnames[:] = kept
        if MANIFEST in filenames:
            manifests.append(Path(dirpath) / MANIFEST)
    return sorted(manifests), gaps


def _dir_roots(roots: list[Path]) -> list[Path]:
    return [r.resolve() for r in roots if r.is_dir()]


def find_discovery_gaps(roots: list[Path]) -> list[str]:
    """Places under a root whose manifests the walk cannot see (#514).

    A directory symlink into a place no root reaches (outside every root,
    or into a skipped build dir), and a directory that cannot be listed.
    `rglob` skipped all of them in silence. A workspace MEMBER behind one
    was already denied by `find_unscanned_workspace_members` (#515); a
    manifest that is not a member (a `core/fuzz`-like crate) was not.
    """
    inside = _dir_roots(roots)
    return [
        gap
        for root in roots if root.is_dir()
        for gap in _walk(root, inside)[1]
    ]


def iter_manifests(roots: list[Path]) -> list[Path]:
    """Every `Cargo.toml` reachable from `roots`, excluding build output.

    A root may be a file (the top-level `Cargo.toml`) or a directory (walked
    recursively, see `_walk`). Cargo's `target/` build dir is excluded
    (`_is_build_dir`) because a vendored or cached dependency's manifest is
    not something this repo's own placement policy governs. A missing root
    silently contributes nothing here — callers that need to know WHY must
    pair this with `find_missing_roots`; `scan` below does exactly that.

    The result is DE-DUPLICATED by resolved path, first occurrence winning.
    `DEFAULT_ROOTS` are disjoint, but a custom invocation can nest one root
    inside another, and since the duplicate-name denial a manifest seen twice would be read as
    two manifests declaring the same `[package].name` — i.e. an overlapping
    root would manufacture a duplicate-name denial out of one innocent file.
    """
    manifests: dict[Path, Path] = {}

    def add(path: Path) -> None:
        manifests.setdefault(path.resolve(), path)

    inside = _dir_roots(roots)
    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            add(root)
            continue
        for path in _walk(root, inside)[0]:
            add(path)
    return list(manifests.values())


def find_empty_roots(roots: list[Path], scanned: list[Path]) -> list[str]:
    """Directory roots that exist but contributed zero manifests (#515).

    `find_missing_roots` tests `.exists()` only, and the zero-manifest check
    in `run_real_scan` is AGGREGATE — so a root that still exists but has
    been emptied (a crate tree moved one level down, a rename that left the
    parent behind) drops every manifest under it while other roots keep the
    total non-zero and the guard prints OK. `payload_guard/scan.py`'s
    `_check_roots_resolve` already gets this right for the sibling guard
    ("contains no *.rs files"); this is the missing half here.

    A root that is itself a FILE is exempt: it contributes exactly itself,
    and `find_missing_roots` already covers its disappearance.
    """
    scanned_resolved = [p.resolve() for p in scanned]
    hits: list[str] = []
    for root in roots:
        if not root.exists() or not root.is_dir():
            continue
        resolved = root.resolve()
        if not any(
            p == resolved or resolved in p.parents for p in scanned_resolved
        ):
            hits.append(
                f"scan root {root} exists but contributed ZERO manifests — an "
                f"emptied or moved crate tree drops coverage silently while "
                f"other roots keep the total non-zero. {REMEDY}"
            )
    return hits
