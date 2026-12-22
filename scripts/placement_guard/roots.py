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


def _is_build_dir(parent: str, name: str, parent_files: list[str]) -> bool:
    """Is `parent/name` Cargo's build directory, `<manifest dir>/target`?

    Anchored (#514): the old rule skipped ANY path component named `target`,
    which dropped a real subtree such as `crates/target/…`. Now only a
    `target` directory sitting beside a `Cargo.toml`, and holding none of its
    own (a crate named `target` does), is treated as build output.
    """
    return (
        name == "target"
        and MANIFEST in parent_files
        and not os.path.lexists(os.path.join(parent, name, MANIFEST))
    )


def _walk(root: Path, inside: list[Path]) -> tuple[list[Path], list[Path]]:
    """(manifests, escaping directory symlinks) under directory `root`.

    `os.walk` never descends a directory symlink, as `rglob` never did. The
    difference is that each one is now LOOKED AT (#514): one resolving
    inside a directory of `inside` is skipped, since its manifests are
    reached through the real path anyway (and following it could cycle);
    one resolving anywhere else is returned, for `find_escaping_symlinks`
    to deny. Following it instead would walk outside the trust boundary.
    """
    manifests: list[Path] = []
    escaping: list[Path] = []
    def unreadable(exc: OSError) -> None:
        raise exc  # an unlistable directory must not drop its manifests silently

    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable):
        dirnames.sort()
        kept = []
        for name in dirnames:
            path = Path(dirpath) / name
            if name == MANIFEST:  # a DIRECTORY named Cargo.toml: denied as unreadable
                manifests.append(path)
            elif path.is_symlink():
                target = path.resolve()
                if not any(target == d or d in target.parents for d in inside):
                    escaping.append(path)
            elif not _is_build_dir(dirpath, name, filenames):
                kept.append(name)
        dirnames[:] = kept
        if MANIFEST in filenames:
            manifests.append(Path(dirpath) / MANIFEST)
    return sorted(manifests), escaping


def _dir_roots(roots: list[Path]) -> list[Path]:
    return [r.resolve() for r in roots if r.is_dir()]


def find_escaping_symlinks(roots: list[Path]) -> list[str]:
    """A directory symlink under a root that leads out of every root (#514).

    `rglob` skipped these in silence, so a workspace member reached through
    one contributed zero manifests and the guard still printed OK.
    """
    inside = _dir_roots(roots)
    return [
        f"{link}: SYMLINKED DIRECTORY leading outside every scan root (to "
        f"{link.resolve()}) — its manifests would go unscanned; replace it "
        f"with a real directory or add its target as a scan root"
        for root in roots if root.is_dir()
        for link in _walk(root, inside)[1]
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
    inside another, and since round 4 a manifest seen twice would be read as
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
