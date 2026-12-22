"""The `Control` fixture type, plus fixture text shared between controls."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Control:
    """One self-test fixture plus what its verdict must SAY.

    `files` maps a relative path to TOML text, so a case can span several
    manifests (needed for every cross-crate control). `expect` / `forbid`
    are substrings matched against the joined violation text.

    A positive control with an EMPTY `expect` is itself a self-test failure:
    asserting only "something fired" is the vacuity #496 found in the
    sibling payload guard, where a mistyped expectation silently degraded a
    control to a presence check. `forbid` is how a control pins the ABSENCE
    of a finding — mis-attribution to an innocent manifest, or a spurious
    denial on a benign shape.
    """

    files: dict[str, str]
    expect: tuple[str, ...] = ()
    forbid: tuple[str, ...] = ()


# Reusable fixture text. A bridge manifest whose `hatch` alias reaches the
# hatch, and one that redeclares `hatch` as empty under the SAME package
# name (the R1 shadow).
_BRIDGE_WITH_HATCH = """
[package]
name = "secretary-ffi-bridge"

[features]
hatch = ["test-support"]
test-support = []
"""

_BRIDGE_SHADOW_EMPTY_HATCH = """
[package]
name = "secretary-ffi-bridge"

[features]
hatch = []
test-support = []
"""
