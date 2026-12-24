"""The placement and structural checks, each returning violation strings."""

from __future__ import annotations

from pathlib import Path

from .config import DENIED_DEP_SECTIONS, FEATURE, REMEDY
from .graph import build_rename_map, iter_dep_sections, package_name, resolve_dep_names


def find_duplicate_package_names(parsed: list[tuple[Path, dict]]) -> list[str]:
    """Two scanned manifests claiming one `[package].name` (#500 R1).

    FAIL-CLOSED rather than silently tolerated: with two manifests claiming
    one crate name, neither this guard nor Cargo can say which of them a
    dependency edge resolves to, and the shape is exactly the shadowing
    exploit R1 demonstrated. The union in `build_feature_graph` keeps the
    closure correct anyway, so this check is the second of two independent
    defences, not the only one.
    """
    by_name: dict[str, list[Path]] = {}
    for manifest, data in parsed:
        name = package_name(data)
        if name is not None:
            by_name.setdefault(name, []).append(manifest)

    hits: list[str] = []
    for name, paths in sorted(by_name.items()):
        if len(paths) > 1:
            joined = ", ".join(str(p) for p in sorted(paths))
            hits.append(
                f"duplicate [package].name {name!r} declared by {len(paths)} "
                f"scanned manifests ({joined}) — a second manifest claiming an "
                f"existing crate name can shadow the first's [features] table, "
                f"and no dependency edge can be attributed to one of them; give "
                f"every scanned manifest a distinct package name"
            )
    return hits


def find_resolver_violations(parsed: list[tuple[Path, dict]]) -> list[str]:
    """Every scanned `[workspace]` must pin the feature resolver (#515 C1).

    THIS IS THE PRECONDITION OF THE WHOLE GUARD. The `[dev-dependencies]`
    placement this file enforces keeps `Detail::for_test` out of a shipped
    artifact ONLY because resolver v2 declines to unify a dev-dependency's
    requested features into a non-test build. Under resolver **v1** the
    three already-sanctioned dev-dependency lines put the hatch straight
    back into `cargo build --release --workspace`, and every check in this
    file still passes — it is asking the right question of the wrong
    universe.

    A VIRTUAL manifest (no `[package]`) defaults to resolver **1**, and
    Cargo says so with a *warning*, which nothing in CI escalates. The root
    manifest here is virtual, so deleting one line silently converts the
    hatch guarantee to nothing. `edition` inference does NOT rescue it:
    edition-based resolver-2 inference keys off the root `[package].edition`,
    which a virtual manifest does not have.

    Accepts `"2"` and `"3"`: resolver 3 is a strict successor (it adds
    MSRV-aware version selection) and keeps v2's feature-unification rules,
    which are the property this guard depends on.

    EDITION INFERENCE is honoured rather than ignored, because ignoring it
    would fail a manifest that is genuinely safe: a NON-virtual workspace
    root (one that also carries `[package]`) infers resolver 2 from
    `edition >= 2021`. `core/fuzz/Cargo.toml` is exactly that shape — a
    `[workspace]` with no `resolver` key that resolves to v2 anyway — and
    denying it would be a false positive that trains a reader to add an
    allowlist rather than to read the rule.
    """
    hits: list[str] = []
    for manifest, data in parsed:
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        resolver = workspace.get("resolver")
        if resolver is not None:
            if resolver not in ("2", "3"):
                hits.append(
                    f"{manifest}: [workspace] sets resolver = {resolver!r}; only "
                    f'"2" or "3" decline to unify a [dev-dependencies] feature '
                    f"into a non-test build, which is the sole reason "
                    f"`{FEATURE}` is absent from shipped artifacts"
                )
            continue
        # No explicit key: safe ONLY if edition inference gives v2, which
        # needs a root `[package]` (a virtual manifest has no edition to
        # infer from and silently falls back to resolver 1).
        package = data.get("package")
        edition = package.get("edition") if isinstance(package, dict) else None
        if isinstance(edition, str) and edition.isdigit() and int(edition) >= 2021:
            continue
        shape = "VIRTUAL (no [package])" if not isinstance(package, dict) else (
            f"[package].edition = {edition!r}"
        )
        hits.append(
            f"{manifest}: [workspace] does not set `resolver` and {shape}, so "
            f"Cargo falls back to resolver 1 with only a WARNING. Under "
            f"resolver 1 a [dev-dependencies] feature IS unified into `cargo "
            f"build --release`, which puts `{FEATURE}` straight back into a "
            f'shipped artifact and makes every other check in this file '
            f'vacuous. Set `resolver = "2"`'
        )
    return hits


def find_feature_liveness_violations(parsed: list[tuple[Path, dict]]) -> list[str]:
    """The guarded feature must still EXIST and still be requested (#515).

    Every other check in this file is conditional on the string `FEATURE`
    appearing somewhere. Rename the bridge's feature `test-support` ->
    `test-hatch` consistently across all four manifests and this guard keeps
    printing OK forever while policing nothing — a vacuity the project's
    `--self-test`-first convention exists to prevent, and one that
    `--self-test` alone cannot catch because it runs on synthetic fixtures
    that carry their own copy of the name.

    Two independent anchors, so a rename trips at least one even if the
    other is legitimately restructured:

    1. Some scanned manifest DECLARES `[features] test-support`.
    2. Some scanned manifest REQUESTS it from a `[dev-dependencies]` edge.

    Anchor 2 is what makes the whole `[dev-dependencies]`-only rule
    load-bearing rather than hypothetical: if nothing requests the feature,
    nothing is being kept out of a shipped artifact.
    """
    declares = [m for m, d in parsed if FEATURE in (d.get("features") or {})]
    requests: list[Path] = []
    for manifest, data in parsed:
        for _label, kind, table in iter_dep_sections(data):
            if kind != "dev-dependencies":
                continue
            for _key, spec in table.items():
                if isinstance(spec, dict) and FEATURE in (spec.get("features") or []):
                    requests.append(manifest)
    hits: list[str] = []
    if not declares:
        hits.append(
            f"no scanned manifest declares `[features] {FEATURE}` — the guarded "
            f"feature was renamed or removed, so every check in this file is "
            f"now vacuous while still reporting OK. Re-point `FEATURE`, or "
            f"retire this guard deliberately."
        )
    if not requests:
        hits.append(
            f"no scanned manifest requests `{FEATURE}` from a "
            f"[dev-dependencies] edge — the placement rule this guard enforces "
            f"has no subject, so a green run proves nothing. Re-point "
            f"`FEATURE`, or retire this guard deliberately."
        )
    return hits


def find_unscanned_workspace_members(
    parsed: list[tuple[Path, dict]], scanned: list[Path]
) -> list[str]:
    """Workspace members whose manifest no scan root reached (#515, #505).

    `DEFAULT_ROOTS` is hardcoded, and its comment claimed it was "verified
    against the `[workspace] members` list" — a one-time human check that
    nothing re-ran. A new top-level crate directory was therefore silently
    unscanned, with the guard printing OK and the manifest count merely
    changing by an amount nobody pins.

    This derives the claim from the manifest instead of from a comment.
    Glob members (`crates/*`) are expanded with `Path.glob` so the check
    tracks the same set Cargo does. Note the deliberate asymmetry with
    `iter_manifests`: NON-members are still scanned (`core/fuzz` is one),
    because this guard's threat model is "any manifest in the repo that can
    turn the feature on", which is wider than workspace membership.
    """
    scanned_resolved = {p.resolve() for p in scanned}
    hits: list[str] = []
    for manifest, data in parsed:
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        members = workspace.get("members")
        if not isinstance(members, list):
            continue
        base = manifest.parent
        for member in sorted(m for m in members if isinstance(m, str)):
            # A member entry may be a literal path or a glob (`crates/*`).
            matches = sorted(base.glob(member)) if any(
                c in member for c in "*?["
            ) else [base / member]
            if not matches:
                hits.append(
                    f"{manifest}: [workspace] members entry {member!r} matches "
                    f"no directory — a stale member entry means the crate it "
                    f"named is no longer scanned by anything. {REMEDY}"
                )
                continue
            for match in matches:
                member_manifest = (match / "Cargo.toml").resolve()
                if member_manifest not in scanned_resolved:
                    hits.append(
                        f"{manifest}: workspace member {member!r} "
                        f"({member_manifest}) is NOT reached by any scan root — "
                        f"DEFAULT_ROOTS is hardcoded, so a new crate directory "
                        f"is invisible to every check in this file while the "
                        f"scan still reports OK. Add its root. {REMEDY}"
                    )
    return hits


def _feature_hits(
    spec: object, reaches_by_name: dict[str, set[str]], candidates: set[str]
) -> list[str]:
    """Which of a dependency entry's requested `features` are `test-support`
    itself, or reach it via the closure of ANY package name the entry
    resolves to (#500 Finding B, R2)."""
    if not isinstance(spec, dict):
        return []
    requested = spec.get("features")
    if not isinstance(requested, list):
        return []
    pool: set[str] = set()
    for candidate in candidates:
        pool |= reaches_by_name.get(candidate, set())
    return [
        f for f in requested
        if isinstance(f, str) and (f == FEATURE or f in pool)
    ]


def find_dependency_violations(
    data: dict,
    label: str,
    reaches_by_name: dict[str, set[str]],
    inherited: dict[str, set[str]] | None = None,
) -> list[str]:
    """`features = [...]` on a non-dev dependency edge that names
    `test-support` directly, names an alias whose closure reaches it, or
    does either through a `package = "..."` RENAME (#500 R2).

    Covers top-level `[dependencies]` / `[build-dependencies]`,
    `[workspace.dependencies]`, and `[target.<spec>.dependencies]` /
    `[target.<spec>.build-dependencies]`. `[dev-dependencies]` and
    `[target.<spec>.dev-dependencies]` are intentionally never reported here
    — that is the sanctioned section — though they DO feed the rename map.
    """
    hits: list[str] = []
    renames = build_rename_map(data, inherited)

    for section_label, kind, table in iter_dep_sections(data):
        if kind not in DENIED_DEP_SECTIONS:
            continue
        for dep_key, spec in table.items():
            if not isinstance(dep_key, str):
                continue
            candidates = resolve_dep_names(renames, dep_key)
            hit_feats = _feature_hits(spec, reaches_by_name, candidates)
            if not hit_feats:
                continue
            alias = (
                ""
                if candidates == {dep_key}
                else f" (resolves to {' / '.join(sorted(candidates))})"
            )
            hits.append(
                f"{label}: [{section_label}] {dep_key}{alias} requests "
                f"{hit_feats!r} (reaches '{FEATURE}') {REMEDY}"
            )

    return hits


def find_feature_table_violations(
    data: dict,
    label: str,
    manifest_reaches: set[str],
    reaches_by_name: dict[str, set[str]],
    inherited: dict[str, set[str]] | None = None,
) -> list[str]:
    """`[features]` entries that turn `test-support` on without a consumer
    ever writing `[dev-dependencies]` at all (#500 I2, generalized to
    aliases by Finding B, to shadowed manifests by R1 and to renamed
    dependencies by R2).

    1. `default`'s closure reaching `test-support` — directly or via any
       chain of same-manifest / cross-crate aliases. Read from THIS
       manifest's own closure (`manifest_reaches`), never a name-keyed one,
       so a same-named sibling can neither erase the finding (#500 R1) nor
       collect the blame for it. Only load-bearing on
       `secretary-ffi-bridge`'s own manifest, but checked on every manifest
       for the same fail-closed reason as the tomllib rewrite: a coincidentally-named
       feature elsewhere costs a one-line allowlist entry, not a missed
       real bypass.
    2. Any feature list value using `<dep>/<feature>` forwarding syntax
       where `<feature>` is `test-support` itself or reaches it via the
       closure of any package name `<dep>` resolves to — regardless of
       whether the forwarding feature is itself reachable from `default`,
       matching the tomllib rewrite's original scope (a non-default, explicitly-
       requested forward is still a bypass of the "only `[dev-dependencies]`"
       rule).
    """
    hits: list[str] = []
    features = data.get("features")
    if not isinstance(features, dict):
        return hits

    if "default" in manifest_reaches:
        hits.append(
            f"{label}: [features] default's closure reaches '{FEATURE}' {REMEDY}"
        )

    renames = build_rename_map(data, inherited)
    for feature_name, values in features.items():
        if not isinstance(values, list):
            continue
        for value in values:
            if not isinstance(value, str) or "/" not in value:
                continue
            dep_key, _, dep_feat = value.partition("/")
            dep_key = dep_key.rstrip("?")
            candidates = resolve_dep_names(renames, dep_key)
            pool: set[str] = set()
            for candidate in candidates:
                pool |= reaches_by_name.get(candidate, set())
            if dep_feat == FEATURE or dep_feat in pool:
                hits.append(
                    f"{label}: [features] {feature_name} forwards {value!r} "
                    f"(reaches '{FEATURE}') {REMEDY}"
                )

    return hits
