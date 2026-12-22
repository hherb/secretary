"""Which manifests a set of scan roots reaches, and which roots are broken."""

from __future__ import annotations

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


def iter_manifests(roots: list[Path]) -> list[Path]:
    """Every `Cargo.toml` reachable from `roots`, excluding build output.

    A root may be a file (the top-level `Cargo.toml`) or a directory (walked
    recursively). `target/` is excluded because a vendored or cached
    dependency's manifest is not something this repo's own placement policy
    governs. A missing root silently contributes nothing here — callers
    that need to know WHY must pair this with `find_missing_roots`; `scan`
    below does exactly that.

    The result is DE-DUPLICATED by resolved path, first occurrence winning.
    `DEFAULT_ROOTS` are disjoint, but a custom invocation can nest one root
    inside another, and since round 4 a manifest seen twice would be read as
    two manifests declaring the same `[package].name` — i.e. an overlapping
    root would manufacture a duplicate-name denial out of one innocent file.
    """
    manifests: dict[Path, Path] = {}

    def add(path: Path) -> None:
        manifests.setdefault(path.resolve(), path)

    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            add(root)
            continue
        for path in sorted(root.rglob("Cargo.toml")):
            if "target" in path.relative_to(root).parts:
                continue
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
