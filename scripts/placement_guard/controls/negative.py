"""Negative controls: each MUST pass with zero violations."""

from __future__ import annotations

from .control import Control

# Negative controls: each MUST pass with zero violations.
NEGATIVE_CONTROLS: dict[str, Control] = {
    # #515 C1's false-positive guards. `resolver_inferred_from_edition` is
    # the `core/fuzz/Cargo.toml` shape — a `[workspace]` with no `resolver`
    # key that infers v2 from a root `[package].edition >= 2021`. Denying it
    # would be a false positive that trains a reader to reach for an
    # allowlist instead of reading the rule.
    "resolver_explicitly_v2": Control(
        files={
            "Cargo.toml": """
[workspace]
resolver = "2"
members = []
""",
        },
    ),
    "resolver_inferred_from_edition": Control(
        files={
            "Cargo.toml": """
[workspace]

[package]
name = "fuzz-like-root"
edition = "2021"
""",
        },
    ),
    # #515 C2's false-positive guard: the SAME inherited rename, requested
    # from the sanctioned section. Resolving the workspace rename must not
    # by itself manufacture a finding.
    "workspace_inherited_rename_on_dev_edge": Control(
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

[dev-dependencies]
mybridge = { workspace = true, features = ["test-support"] }
""",
        },
    ),
    # `[target.<spec>.dev-dependencies]` is the sanctioned section too — the
    # target qualifier must not turn a legitimate dev edge into a finding.
    "target_specific_dev_edge": Control(
        files={
            "Cargo.toml": """
[target."cfg(unix)".dev-dependencies]
secretary-ffi-bridge = { path = "..", features = ["test-support"] }
""",
        },
    ),
    "legit_dev_dependency": Control(
        files={
            "Cargo.toml": """
[dev-dependencies]
secretary-ffi-bridge = { path = "..", features = ["test-support"] }
""",
        },
    ),
    # Finding B's false-positive guard: an alias chain that does NOT reach
    # `test-support` must not be flagged, even in the same two-file shape
    # as the positive `alias_requested_by_dependent` control above.
    "alias_chain_not_reaching": Control(
        files={
            "bridge/Cargo.toml": """
[package]
name = "secretary-ffi-bridge"

[features]
unrelated = []
test-support = []
""",
            "consumer/Cargo.toml": """
[dependencies]
secretary-ffi-bridge = { path = "../bridge", features = ["unrelated"] }
""",
        },
    ),
    # R2's false-positive guard: a LEGITIMATE rename whose requested feature
    # does not reach the hatch. Resolving the rename must not, by itself,
    # manufacture a finding.
    "r2_renamed_dep_not_reaching": Control(
        files={
            "bridge/Cargo.toml": """
[package]
name = "secretary-ffi-bridge"

[features]
unrelated = []
test-support = []
""",
            "consumer/Cargo.toml": """
[dependencies]
mybridge = { path = "../bridge", package = "secretary-ffi-bridge", features = ["unrelated"] }
""",
        },
    ),
    # The closure must TERMINATE on a mutual reference that never reaches —
    # the other half of `cycle_reaching`. A hang here fails the whole run.
    "cycle_not_reaching": Control(
        files={
            "Cargo.toml": """
[features]
default = ["ping"]
ping = ["pong"]
pong = ["ping"]
test-support = []
""",
        },
    ),
}
