"""The cargo-backed controls: every fixture here builds the `mutdemo` crate.

Split out of `controls.py` (#661) when the scoped-probe pair took it past the
500-line guideline. `_build_rust_crate`, `C10` and `N4` are a verbatim move;
`C15` and `N5` are new. The control TABLES stay in `controls.py`, so there is
still one place that says what the self-test runs.
"""

from __future__ import annotations

from pathlib import Path

from mutation_harness.fixture import _write
from mutation_harness.types import Expect, Lang, MutationSpec, RustProbe


# --- Rust fixture: a standalone crate, deliberately outside any workspace ---
def _build_rust_crate(root: Path, lib_body: str) -> None:
    _write(
        root, "Cargo.toml",
        """
        [package]
        name = "mutdemo"
        version = "0.0.0"
        edition = "2021"

        [workspace]
        """,
    )
    _write(root, "src/lib.rs", lib_body)


# --- C10: a Rust edit the compiler cannot see ------------------------------
def _build_c10(root: Path) -> MutationSpec:
    """An edit genuinely invisible to codegen must be `NOT_LIVE`.

    The FIRST version of this fixture inserted a comment line BEFORE
    `pub fn answer()`, on the theory that a comment carries no bytes into
    the compiled artifact. Verified false by execution: `rustc` embeds
    per-item SPAN (source line/column) information into crate metadata
    (`.rmeta`) regardless of release/debug profile — used for cross-crate
    diagnostics and inlining — so shifting `answer()`'s start line by one
    changed the `.rmeta` bytes, and the control reported `UNEXPECTED_GREEN`
    (live, gate passed) instead of `NOT_LIVE`. Exactly the failure mode
    the design doc's Task 6 Step 5 warned about ("release builds can embed
    source paths or line tables") and told the implementer to fix by
    construction rather than by weakening the control.

    A SECOND version moved the comment to the file's LAST line, after every
    item, on the theory that a line shifting no other item's span would
    leave nothing for cross-crate metadata to reference differently.
    Verified false too, by a controlled experiment outside the harness (two
    back-to-back `cargo build`s of the identical file reproduce the
    identical `.rlib`/`.rmeta` bytes — ruling out build-time
    non-determinism — and reverting a byte-for-byte-identical file after a
    trailing-comment edit reproduces the ORIGINAL hash exactly): `rustc`
    embeds a whole-file content checksum into `.rmeta` for every
    `SourceFile` that contributes to the crate (used to validate debuginfo
    against source), independent of whether any exported item's span
    changed. That checksum makes a byte-identical artifact UNREACHABLE for
    *any* textual edit to a file the crate's build graph actually reads —
    not a fixture-placement problem `--release` or comment-placement can
    route around.

    This version therefore mutates a file the build graph does not read at
    all: `README.md`, never `mod`-declared and never opened by `cargo
    build`/`cargo test`. That is `NOT_LIVE`'s literal claim — "a Rust edit
    the compiler cannot see" — made true by construction rather than by
    hoping a comment goes unhashed. `cargo build`'s liveness probe
    (`rust_artifact_hashes`) sees byte-identical `.rlib`/`.rmeta` before and
    after, verified by execution.
    """
    _build_rust_crate(
        root,
        """
        pub fn answer() -> u32 {
            42
        }

        #[test]
        fn answer_is_42() {
            assert_eq!(answer(), 42);
        }
        """,
    )
    _write(root, "README.md", "notes: unchanged\n")
    return MutationSpec(
        id="C10", lang=Lang.RUST, path="README.md",
        old="notes: unchanged",
        new="notes: mutated, but cargo never reads this file",
        gate="cargo test --release", expect=Expect.RED, probe=RustProbe("mutdemo"),
    )


# --- N4: a Rust edit the compiler DOES see ---------------------------------
def _build_n4(root: Path) -> MutationSpec:
    _build_rust_crate(
        root,
        """
        pub fn answer() -> u32 {
            42
        }

        #[test]
        fn answer_is_42() {
            assert_eq!(answer(), 42);
        }
        """,
    )
    return MutationSpec(
        id="N4", lang=Lang.RUST, path="src/lib.rs", old="    42", new="    43",
        gate="cargo test --release", expect=Expect.RED,
        expect_red=("answer_is_42",), probe=RustProbe("mutdemo"),
    )


# --- C15 / N5: an edit to an INTEGRATION TEST, unscoped vs scoped probe (#661) ---
#
# The pair pins what was only MEASURED when `RustProbe` gained `test`: that
# under `--test <target>` cargo's JSON names the test EXECUTABLE as a
# `compiler-artifact`, so an edit to a `tests/*.rs` file changes the hashed
# set. Same fixture, same mutation, same gate; only the probe's scope differs.
# A future cargo that stopped naming test executables (or a filter change in
# `rust_artifact_hashes`) turns N5 into `NOT_LIVE` and reds it by name, where
# before it would have silently put every `core/tests/**` row back to
# `NOT_LIVE`.
_IT_TARGET = "answer_it"
_IT_GATE = f"cargo test --release --test {_IT_TARGET}"


def _build_integration_test_crate(root: Path) -> None:
    _build_rust_crate(root, "pub fn answer() -> u32 {\n    42\n}\n")
    _write(
        root, f"tests/{_IT_TARGET}.rs",
        """
        #[test]
        fn answer_is_42_from_outside() {
            assert_eq!(mutdemo::answer(), 42);
        }
        """,
    )


def _it_spec(id: str, probe: RustProbe, expect_red: tuple[str, ...] = ()) -> MutationSpec:
    return MutationSpec(
        id=id, lang=Lang.RUST, path=f"tests/{_IT_TARGET}.rs",
        old="mutdemo::answer(), 42", new="mutdemo::answer(), 43",
        gate=_IT_GATE, expect=Expect.RED, expect_red=expect_red, probe=probe,
    )


def _build_c15(root: Path) -> MutationSpec:
    """The UNSCOPED probe builds the library alone, which never reads
    `tests/`, so a mutation its gate genuinely catches still reads
    `NOT_LIVE`. This is the under-reporting the scope exists to fix; N5 is
    the same row with the scope added."""
    _build_integration_test_crate(root)
    return _it_spec("C15", RustProbe("mutdemo"))


def _build_n5(root: Path) -> MutationSpec:
    """The SCOPED probe must see the edit: live only if cargo names the test
    executable it built under `--test`, and caught by the named test."""
    _build_integration_test_crate(root)
    return _it_spec(
        "N5", RustProbe("mutdemo", test=_IT_TARGET),
        expect_red=("answer_is_42_from_outside",),
    )
