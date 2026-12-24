"""Positive controls: each MUST be denied, AND must say what `expect` says."""

from __future__ import annotations

from .control import _BRIDGE_SHADOW_EMPTY_HATCH, _BRIDGE_WITH_HATCH, Control

# Positive controls: each MUST be denied, AND must say what `expect` says.
POSITIVE_CONTROLS: dict[str, Control] = {
    "base_normal_dependency": Control(
        files={
            "Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = "..", features = ["test-support"] }
""",
        },
        expect=("[dependencies] secretary-ffi-bridge requests ['test-support']",),
    ),
    "default_feature_list": Control(
        files={
            "Cargo.toml": """
[features]
default = ["test-support"]
test-support = []
""",
        },
        expect=("[features] default's closure reaches 'test-support'",),
    ),
    "crate_forwarded_feature": Control(
        files={
            "Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = ".." }

[features]
extra = ["secretary-ffi-bridge/test-support"]
""",
        },
        expect=("[features] extra forwards 'secretary-ffi-bridge/test-support'",),
    ),
    "multiline_inline_table_array": Control(
        files={
            "Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = "..", features = [
  "test-support",
] }
""",
        },
        expect=("[dependencies] secretary-ffi-bridge requests ['test-support']",),
    ),
    "indented_table_header": Control(
        files={
            "Cargo.toml": """
  [dependencies]
secretary-ffi-bridge = { path = "..", features = ["test-support"] }
""",
        },
        expect=("[dependencies] secretary-ffi-bridge requests ['test-support']",),
    ),
    # --- Finding B: alias-of-test-support bypasses ---
    "alias_default_reaches": Control(
        # (a) One file, no consumer needed: `default` reaches `test-support`
        # through a same-manifest alias hop (`hatch`).
        files={
            "Cargo.toml": """
[features]
default = ["hatch"]
hatch = ["test-support"]
test-support = []
""",
        },
        expect=("[features] default's closure reaches 'test-support'",),
    ),
    "alias_requested_by_dependent": Control(
        # (b) A consumer requests the ALIAS (not `test-support` itself) on
        # a plain `[dependencies]` edge; the bridge's own manifest defines
        # the alias. Two files, one shared scan root.
        files={
            "bridge/Cargo.toml": _BRIDGE_WITH_HATCH,
            "consumer/Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = "../bridge", features = ["hatch"] }
""",
        },
        expect=("[dependencies] secretary-ffi-bridge requests ['hatch']",),
    ),
    "alias_forwarded_by_dependent": Control(
        # Finding B names THREE sites needing the closure treatment: the
        # `default` check, the dependency-edge check (control above), and
        # the cross-crate `<crate>/<feature>` FORWARDING check. This is the
        # dedicated control for the third: a consumer forwards the ALIAS
        # (not `test-support` itself) through its own `[features]` table,
        # never requesting it directly on the dependency edge.
        files={
            "bridge/Cargo.toml": _BRIDGE_WITH_HATCH,
            "consumer/Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = "../bridge" }

[features]
extra = ["secretary-ffi-bridge/hatch"]
""",
        },
        expect=("[features] extra forwards 'secretary-ffi-bridge/hatch'",),
    ),
    # --- Alias-closure mechanisms, previously verified ad hoc, now pinned ---
    "transitive_chain": Control(
        # `default` reaches only on the THIRD closure pass. The alias fix's
        # mutation G5 (single pass instead of a fixed point) was verified by
        # hand; this control makes the iteration permanently load-bearing.
        files={
            "Cargo.toml": """
[features]
default = ["hop_a"]
hop_a = ["hop_b"]
hop_b = ["test-support"]
test-support = []
""",
        },
        expect=("[features] default's closure reaches 'test-support'",),
    ),
    "cycle_reaching": Control(
        # A mutual reference that DOES reach. Must terminate and deny; the
        # closure's monotonicity is what makes cycle bookkeeping unnecessary.
        files={
            "Cargo.toml": """
[features]
default = ["ping"]
ping = ["pong"]
pong = ["ping", "test-support"]
test-support = []
""",
        },
        expect=("[features] default's closure reaches 'test-support'",),
    ),
    "cross_crate_two_hop": Control(
        # bridge -> mid -> consumer, forwarding the alias at each hop.
        files={
            "bridge/Cargo.toml": _BRIDGE_WITH_HATCH,
            "mid/Cargo.toml": """
[package]
name = "mid-crate"

[dependencies]
secretary-ffi-bridge = { path = "../bridge" }

[features]
midfeat = ["secretary-ffi-bridge/hatch"]
""",
            "consumer/Cargo.toml": """
[dependencies]
mid-crate = { path = "../mid", features = ["midfeat"] }
""",
        },
        expect=(
            "mid/Cargo.toml: [features] midfeat forwards "
            "'secretary-ffi-bridge/hatch'",
            "consumer/Cargo.toml: [dependencies] mid-crate requests ['midfeat']",
        ),
    ),
    "weak_dep_forward": Control(
        # Cargo's weak-dependency `?` prefix must not hide the forward.
        files={
            "bridge/Cargo.toml": _BRIDGE_WITH_HATCH,
            "consumer/Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = "../bridge", optional = true }

[features]
extra = ["secretary-ffi-bridge?/hatch"]
""",
        },
        expect=("[features] extra forwards 'secretary-ffi-bridge?/hatch'",),
    ),
    # --- R1: a same-named manifest shadowing another's [features] table ---
    "r1_dup_name_shadow_last": Control(
        # The reviewer's exact repro. The alias fix keyed the closure on
        # `[package].name` with last-writer-wins, so the shadow SORTING
        # LAST erased the real declaration and the scan read "OK".
        files={
            "aa_bridge/Cargo.toml": """
[package]
name = "secretary-ffi-bridge"

[features]
default = ["test-support"]
test-support = []
""",
            "zz_shadow/Cargo.toml": """
[package]
name = "secretary-ffi-bridge"

[features]
default = []
""",
        },
        expect=(
            "aa_bridge/Cargo.toml: [features] default's closure reaches",
            "duplicate [package].name 'secretary-ffi-bridge'",
        ),
        # The shadow declares `default = []`. Blaming it too was the alias fix's
        # false-positive half of R1; per-manifest keying is what ends it.
        forbid=("zz_shadow/Cargo.toml: [features] default's closure reaches",),
    ),
    "r1_dup_name_shadow_first": Control(
        # Same exploit, opposite path ordering. The alias fix DENIED this one —
        # but flagged BOTH manifests, the false-positive half of R1.
        files={
            "aa_shadow/Cargo.toml": """
[package]
name = "secretary-ffi-bridge"

[features]
default = []
""",
            "zz_bridge/Cargo.toml": """
[package]
name = "secretary-ffi-bridge"

[features]
default = ["test-support"]
test-support = []
""",
        },
        expect=(
            "zz_bridge/Cargo.toml: [features] default's closure reaches",
            "duplicate [package].name 'secretary-ffi-bridge'",
        ),
        forbid=("aa_shadow/Cargo.toml: [features] default's closure reaches",),
    ),
    "r1_dup_name_benign": Control(
        # R1's FALSE-POSITIVE shape: two same-named manifests, NEITHER
        # reaching the hatch. Fail-closed was chosen over union-and-shrug,
        # so this IS denied — but only for the duplicate name. It must not
        # manufacture a placement finding out of two innocent manifests.
        files={
            "a/Cargo.toml": """
[package]
name = "benign-dup"

[features]
foo = []
""",
            "b/Cargo.toml": """
[package]
name = "benign-dup"

[features]
bar = []
""",
        },
        expect=("duplicate [package].name 'benign-dup'",),
        forbid=("reaches 'test-support'", "requests ", "forwards "),
    ),
    "r1_dup_name_shadow_cross_crate": Control(
        # R1 one level out: the shadow redeclares the ALIAS as empty rather
        # than `default`, so a name-keyed last-writer-wins closure loses the
        # reaching definition and the consumer's edge goes unnoticed. Pins
        # the by-name UNION, not just the per-manifest keying.
        files={
            "aa_bridge/Cargo.toml": _BRIDGE_WITH_HATCH,
            "zz_bridge/Cargo.toml": _BRIDGE_SHADOW_EMPTY_HATCH,
            "consumer/Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = "../aa_bridge", features = ["hatch"] }
""",
        },
        expect=(
            "consumer/Cargo.toml: [dependencies] secretary-ffi-bridge "
            "requests ['hatch']",
            "duplicate [package].name 'secretary-ffi-bridge'",
        ),
    ),
    # --- R2: `package = "..."` renames the dependency key ---
    "r2_renamed_dep_requests_alias": Control(
        # The edge names `mybridge`; the closure is keyed on the real
        # package name. Without rename resolution the lookup misses and the
        # hatch ships.
        files={
            "bridge/Cargo.toml": _BRIDGE_WITH_HATCH,
            "consumer/Cargo.toml": """
[dependencies]
mybridge = { path = "../bridge", package = "secretary-ffi-bridge", features = ["hatch"] }
""",
        },
        expect=(
            "[dependencies] mybridge (resolves to mybridge / "
            "secretary-ffi-bridge) requests ['hatch']",
        ),
    ),
    "r2_renamed_dep_forwards_alias": Control(
        # Same rename, reached through the consumer's own `[features]`
        # forwarding string instead of the dependency edge.
        files={
            "bridge/Cargo.toml": _BRIDGE_WITH_HATCH,
            "consumer/Cargo.toml": """
[dependencies]
mybridge = { path = "../bridge", package = "secretary-ffi-bridge" }

[features]
x = ["mybridge/hatch"]
""",
        },
        expect=("[features] x forwards 'mybridge/hatch'",),
    ),
    # ---- #515 C1: the resolver pin -------------------------------------
    # Under resolver 1 every OTHER check in this file is asking the right
    # question of the wrong universe, so the precondition gets the same
    # positive-control treatment as the rules it underwrites.
    "resolver_absent_virtual_manifest": Control(
        files={
            "Cargo.toml": """
[workspace]
members = []
""",
        },
        expect=(
            "[workspace] does not set `resolver` and VIRTUAL (no [package])",
        ),
    ),
    "resolver_explicitly_v1": Control(
        files={
            "Cargo.toml": """
[workspace]
resolver = "1"
members = []
""",
        },
        expect=("[workspace] sets resolver = '1'",),
    ),
    "resolver_absent_old_edition": Control(
        files={
            "Cargo.toml": """
[workspace]

[package]
name = "old-edition-root"
edition = "2018"
""",
        },
        expect=("[workspace] does not set `resolver` and [package].edition = '2018'",),
    ),
    # ---- #515 C2: the workspace-inherited `package = "..."` rename ------
    # PROVEN by execution to enable `test-support` in a real `cargo build
    # --release` while this guard printed OK: the rename lives in the ROOT
    # manifest, the member writes only `workspace = true`, and a
    # manifest-local rename map cannot see it.
    "workspace_inherited_rename_on_normal_edge": Control(
        files={
            "Cargo.toml": """
[workspace]
resolver = "2"
members = ["consumer"]

[workspace.dependencies]
mybridge = { path = "bridge", package = "secretary-ffi-bridge" }
""",
            "bridge/Cargo.toml": """
[package]
name = "secretary-ffi-bridge"

[features]
test-support = []
""",
            "consumer/Cargo.toml": """
[package]
name = "consumer"

[dependencies]
mybridge = { workspace = true, features = ["test-support"] }
""",
        },
        expect=("mybridge (resolves to mybridge / secretary-ffi-bridge) "
                "requests ['test-support']",),
    ),
    # ---- #515 (#505): DEFAULT_ROOTS completeness, derived not asserted ---
    "workspace_member_outside_scan_roots": Control(
        files={
            "Cargo.toml": """
[workspace]
resolver = "2"
members = ["no_such_crate"]
""",
        },
        expect=("workspace member 'no_such_crate'", "is NOT reached by any scan root"),
    ),
    # ---- I4: three denied dependency shapes that had NO positive control -
    # Each denies today, but nothing observed it denying, so each could be
    # switched off with `--self-test` green.
    "build_dependencies_edge": Control(
        files={
            "Cargo.toml": """
[build-dependencies]
secretary-ffi-bridge = { path = "..", features = ["test-support"] }
""",
        },
        expect=("[build-dependencies] secretary-ffi-bridge requests ['test-support']",),
    ),
    "target_specific_normal_edge": Control(
        files={
            "Cargo.toml": """
[target."cfg(unix)".dependencies]
secretary-ffi-bridge = { path = "..", features = ["test-support"] }
""",
        },
        expect=("target.cfg(unix).dependencies",),
    ),
    "workspace_dependencies_edge": Control(
        files={
            "Cargo.toml": """
[workspace]
resolver = "2"

[workspace.dependencies]
secretary-ffi-bridge = { path = "..", features = ["test-support"] }
""",
        },
        expect=("[workspace.dependencies] secretary-ffi-bridge requests ['test-support']",),
    ),
}
