"""Dependency-key renames and the feature-reachability closure."""

from __future__ import annotations

from pathlib import Path

from .config import ALL_DEP_SECTIONS, FEATURE


def package_name(data: dict) -> str | None:
    """`[package].name`, or None for a manifest that declares no package.

    The name is the ONLY handle another manifest has on this one: a
    dependency edge and a `<crate>/<feature>` forwarding string both name a
    crate, never a path. A manifest with no `[package]` table (a virtual
    workspace-only `Cargo.toml`, or a bare self-test fixture) is therefore
    unreachable from any other manifest — it still gets its own per-manifest
    closure, it just contributes nothing that a cross-crate lookup can find.
    """
    pkg = data.get("package")
    if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
        return pkg["name"]
    return None


def iter_dep_sections(data: dict) -> list[tuple[str, str, dict]]:
    """Every dependency table in a manifest as `(label, kind, table)`.

    `kind` is the bare section kind (`dependencies` / `dev-dependencies` /
    `build-dependencies`) so callers can filter on policy; `label` is the
    human-readable path to it (`target.cfg(unix).dependencies`, …).
    """
    out: list[tuple[str, str, dict]] = []

    def add(label: str, kind: str, table: object) -> None:
        if isinstance(table, dict):
            out.append((label, kind, table))

    for kind in ALL_DEP_SECTIONS:
        add(kind, kind, data.get(kind))

    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        # Cargo has no `[workspace.dev-dependencies]`; the one workspace
        # table feeds both, so it is treated as non-dev (fail-closed).
        add("workspace.dependencies", "dependencies", workspace.get("dependencies"))

    target = data.get("target")
    if isinstance(target, dict):
        for spec_key, spec_val in target.items():
            if not isinstance(spec_val, dict):
                continue
            for kind in ALL_DEP_SECTIONS:
                add(f"target.{spec_key}.{kind}", kind, spec_val.get(kind))

    return out


def build_rename_map(
    data: dict, inherited: dict[str, set[str]] | None = None
) -> dict[str, set[str]]:
    """Dependency KEY -> the package names it can refer to (#500 R2).

    `mybridge = { package = "secretary-ffi-bridge" }` makes `mybridge` the
    name every dependency edge and every `mybridge/feat` forwarding string
    in THIS manifest uses, while the crate it resolves to — the thing the
    feature closure is keyed on — is `secretary-ffi-bridge`. Without this
    map the closure lookup misses entirely.

    The key itself is ALWAYS kept in the candidate set alongside any
    rename: fail-closed, so an alias that happens to shadow a real crate
    name is checked both ways rather than only one.

    `inherited` carries WORKSPACE-LEVEL renames (#515 C2). Cargo lets the
    `package = "..."` rename live in the ROOT manifest's
    `[workspace.dependencies]` while the member writes only
    `mybridge = { workspace = true, features = ["test-support"] }`. Reading
    the member manifest alone, `mybridge` resolves to `{"mybridge"}`, the
    feature-closure lookup misses `secretary-ffi-bridge` entirely, and the
    request is invisible — verified by execution to enable `test-support`
    in a real `cargo build --release` while this guard printed OK. Merging
    the workspace map in is purely ADDITIVE, so it can only ever widen the
    candidate set: fail-closed, same as the key-always-kept rule above.
    """
    renames: dict[str, set[str]] = {}
    if inherited:
        for key, names in inherited.items():
            renames.setdefault(key, set()).update(names)
    for _label, _kind, table in iter_dep_sections(data):
        for key, spec in table.items():
            if not isinstance(key, str):
                continue
            candidates = renames.setdefault(key, {key})
            candidates.add(key)
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                candidates.add(spec["package"])
    return renames


def build_workspace_rename_map(
    parsed: list[tuple[Path, dict]],
) -> dict[str, set[str]]:
    """Renames declared in any scanned `[workspace.dependencies]` (#515 C2).

    Workspace inheritance is repo-global, not manifest-local: a member that
    writes `dep = { workspace = true }` picks up whatever the root declared,
    including a `package = "..."` rename. This collects those so
    `build_rename_map` can merge them into every member's local map.

    Collected across ALL scanned manifests rather than only the root, and
    unioned rather than overwritten, because this guard already tolerates
    more than one `[workspace]` in the tree (`core/fuzz` is a second one).
    A key declared by two workspaces contributes both candidates — again
    fail-closed.
    """
    inherited: dict[str, set[str]] = {}
    for _manifest, data in parsed:
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        table = workspace.get("dependencies")
        if not isinstance(table, dict):
            continue
        for key, spec in table.items():
            if not isinstance(key, str):
                continue
            candidates = inherited.setdefault(key, {key})
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                candidates.add(spec["package"])
    return inherited


def resolve_dep_names(renames: dict[str, set[str]], key: str) -> set[str]:
    """Candidate package names for a dependency key (see `build_rename_map`).

    A key with no dependency entry in this manifest — a forwarding string
    naming a crate that is not declared here — resolves to itself.
    """
    return renames.get(key, {key})


def build_feature_graph(
    parsed: list[tuple[Path, dict]],
    inherited: dict[str, set[str]] | None = None,
) -> tuple[dict[Path, set[str]], dict[str, set[str]]]:
    """Fixed-point closure of "which `[features]` keys reach `test-support`",
    over ALL scanned manifests (#500: alias Finding B, shadow R1, rename R2).

    Returns `(by_manifest, by_name)`:
      - `by_manifest[path]` — that ONE manifest's own reaching features.
        Keyed by PATH, never by package name, so a second manifest claiming
        the same `[package].name` cannot erase this one's `[features]`
        table (#500 R1) and a violation is attributed to the manifest that
        actually declares it.
      - `by_name[crate]` — the UNION of `by_manifest` over every manifest
        declaring `crate`. Cross-crate lookups (a dependency edge, a
        `<crate>/<feature>` forward) have only a name to go on, and a
        shadow manifest redeclaring an alias as empty must not mask a
        sibling that defines it as reaching, so the union is the
        fail-closed resolution of that ambiguity. A duplicate name is
        separately DENIED outright by `find_duplicate_package_names`.

    A feature `F` of manifest `M` is added to `by_manifest[M]` if any listed
    value is:
      - the literal string `test-support` (the base case), or
      - a bare name (no `/`) already in `by_manifest[M]` — a same-manifest
        reference to a feature that itself reaches, or
      - `<dep_key>/<feature>` (Cargo's forwarding syntax, `?` weak-dependency
        prefix stripped) where `<feature>` is `test-support` itself or is
        already reachable under ANY package name `<dep_key>` resolves to.

    This only ever ADDS members to a set, never removes one, so repeating
    the pass until nothing changes always reaches a fixed point — a mutual
    reference (`a = ["b"], b = ["a"]`) just never grows past empty unless
    one of them separately reaches `test-support`, with no special cycle
    detection required. `cycle_reaching` / `cycle_not_reaching` pin both
    directions of that claim.
    """
    nodes: list[Path] = []
    features_of: dict[Path, dict[str, list[str]]] = {}
    renames_of: dict[Path, dict[str, set[str]]] = {}
    nodes_by_name: dict[str, list[Path]] = {}

    for manifest, data in parsed:
        nodes.append(manifest)
        renames_of[manifest] = build_rename_map(data, inherited)
        table: dict[str, list[str]] = {}
        features = data.get("features")
        if isinstance(features, dict):
            for fname, values in features.items():
                if isinstance(fname, str) and isinstance(values, list):
                    table[fname] = [v for v in values if isinstance(v, str)]
        features_of[manifest] = table
        name = package_name(data)
        if name is not None:
            nodes_by_name.setdefault(name, []).append(manifest)

    by_manifest: dict[Path, set[str]] = {m: set() for m in nodes}

    def name_reaches(name: str) -> set[str]:
        """Live union over every manifest declaring `name` — recomputed on
        each lookup so growth propagates within a single pass."""
        out: set[str] = set()
        for m in nodes_by_name.get(name, ()):
            out |= by_manifest[m]
        return out

    changed = True
    while changed:
        changed = False
        for manifest in nodes:
            renames = renames_of[manifest]
            reached = by_manifest[manifest]
            for fname, values in features_of[manifest].items():
                if fname in reached:
                    continue
                for value in values:
                    if value == FEATURE:
                        reached.add(fname)
                        changed = True
                        break
                    if "/" in value:
                        dep_key, _, dep_feat = value.partition("/")
                        dep_key = dep_key.rstrip("?")
                        candidates = resolve_dep_names(renames, dep_key)
                        if dep_feat == FEATURE or any(
                            dep_feat in name_reaches(c) for c in candidates
                        ):
                            reached.add(fname)
                            changed = True
                            break
                    elif value in reached:
                        reached.add(fname)
                        changed = True
                        break

    by_name = {name: name_reaches(name) for name in nodes_by_name}
    return by_manifest, by_name
