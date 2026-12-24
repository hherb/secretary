"""`--self-test`: the control corpus plus the standalone checks."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from .config import FEATURE
from .controls import NEGATIVE_CONTROLS, POSITIVE_CONTROLS
from .roots import find_empty_roots, iter_manifests
from .rules import find_feature_liveness_violations
from .scan import _quiet_scan_rc, scan

# Where the control tables live. The label-uniqueness check counts the
# textual `Control(` entries in every module here (#506: this used to be
# `Path(__file__)`, when the tables shared one file with the guard).
CONTROLS_DIR = Path(__file__).resolve().parent / "controls"


def _write_fixture(case_dir: Path, files: dict[str, str]) -> None:
    for rel_path, text in files.items():
        target = case_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)


def _unreadable_manifest_issue(case_dir: Path, exc_name: str) -> str | None:
    """Why an unreadable manifest under `case_dir` was NOT denied cleanly.

    Both `scan()` and `run_real_scan()`'s re-parse read every manifest, and
    each used to let an OSError / UnicodeDecodeError escape as a traceback
    (#506). The real scan must instead print a `DENIED:` line naming the
    exception, and exit non-zero. A raise here is caught and reported as the
    failure it is, rather than crashing the rest of the self-test.
    """
    try:
        violations, count, _missing = scan([case_dir])
        rc, captured = _quiet_scan_rc([case_dir])
    except Exception as exc:  # noqa: BLE001 — the raise IS the defect probed
        return f"raised {type(exc).__name__} instead of denying: {exc}"
    if count != 1:
        return f"contributed {count} manifests, expected 1 (fixture bug)"
    joined = "\n".join(violations)
    if "UNREADABLE MANIFEST" not in joined or exc_name not in joined:
        return f"scan() did not report it as an unreadable {exc_name}: {violations!r}"
    if rc == 0 or "DENIED:" not in captured or exc_name not in captured:
        return f"run_real_scan returned {rc} without a DENIED line naming {exc_name}"
    return None


def _discovery_reach_issues(tmp_path: Path) -> int:
    """#514: what discovery REACHES, both directions. Returns a fail count.

    A corpus control writes plain files, so none can plant a symlink or a
    nested `target/`; these fixtures are built by hand instead.
    """
    fails = 0
    clean = "[dev-dependencies]\n"

    # A directory symlink leading OUT of every scan root must be denied by
    # name. `rglob` never followed it and said nothing, so a non-member
    # manifest behind it (a member is caught by the workspace-member check)
    # dropped out of the manifest count in silence.
    outside = tmp_path / "symlink_outside"
    _write_fixture(outside, {"Cargo.toml": clean})
    escape_root = tmp_path / "symlink_escape"
    _write_fixture(escape_root, {"Cargo.toml": clean})
    (escape_root / "member").symlink_to(outside, target_is_directory=True)
    violations, _count, _missing = scan([escape_root])
    rc, captured = _quiet_scan_rc([escape_root])
    if not any("SYMLINKED DIRECTORY" in v and "member" in v for v in violations):
        print(f"SELF-TEST FAIL: a directory symlink leading out of every scan "
              f"root was not reported by scan(): {violations!r}")
        fails += 1
    elif rc == 0 or "DENIED:" not in captured or "SYMLINKED DIRECTORY" not in captured:
        print("SELF-TEST FAIL: the discovery-gap check is not WIRED into "
              "run_real_scan")
        print(captured)
        fails += 1

    # In-root is not enough: a link into a skipped build dir reaches
    # manifests the walk never visits by their real path.
    build_link = tmp_path / "symlink_into_build"
    _write_fixture(build_link, {"Cargo.toml": clean,
                                "target/foo/Cargo.toml": clean})
    (build_link / "alias").symlink_to(build_link / "target" / "foo",
                                      target_is_directory=True)
    violations, _count, _missing = scan([build_link])
    if not any("SYMLINKED DIRECTORY" in v and "alias" in v for v in violations):
        print(f"SELF-TEST FAIL: a directory symlink into a skipped `target` "
              f"build dir was not reported: {violations!r}")
        fails += 1

    # A directory that cannot be listed: `rglob` skipped it silently.
    locked_root = tmp_path / "unlistable"
    _write_fixture(locked_root, {"Cargo.toml": clean, "locked/Cargo.toml": clean})
    locked = locked_root / "locked"
    locked.chmod(0)
    try:
        # shortcut: chmod 0 does not stop root, so the probe is skipped there.
        if not os.access(locked, os.R_OK):
            violations, _count, _missing = scan([locked_root])
            if not any("UNREADABLE DIRECTORY" in v and "locked" in v
                       for v in violations):
                print(f"SELF-TEST FAIL: a directory that cannot be listed was "
                      f"not reported: {violations!r}")
                fails += 1
    finally:
        locked.chmod(0o755)

    # A symlink whose target is INSIDE a scan root is harmless — the real
    # path is scanned anyway — so it must neither deny nor double-count.
    inner_root = tmp_path / "symlink_inside"
    _write_fixture(inner_root, {"real/Cargo.toml": clean})
    (inner_root / "alias").symlink_to(inner_root / "real", target_is_directory=True)
    violations, count, _missing = scan([inner_root])
    if violations or count != 1:
        print(f"SELF-TEST FAIL: an in-root directory symlink produced "
              f"{violations!r} over {count} manifests, expected none over 1")
        fails += 1

    # The `target` exclusion is ANCHORED: only Cargo's `<manifest dir>/target`
    # build dir is skipped. A `target` directory with no manifest beside it,
    # or one that is itself a crate, is a real subtree and must be scanned.
    target_root = tmp_path / "target_anchor"
    _write_fixture(target_root, {
        "Cargo.toml": clean,
        "target/debug/build/dep/Cargo.toml": clean,  # build output: skipped
        "crates/target/Cargo.toml": clean,           # no manifest beside it
        "loose/target/sub/Cargo.toml": clean,        # ditto, nor inside it
        "pkg/Cargo.toml": clean,
        "pkg/target/Cargo.toml": clean,              # a crate named `target`
    })
    reached = {p.relative_to(target_root).as_posix()
               for p in iter_manifests([target_root])}
    want = {"Cargo.toml", "crates/target/Cargo.toml",
            "loose/target/sub/Cargo.toml", "pkg/Cargo.toml",
            "pkg/target/Cargo.toml"}
    if reached != want:
        print(f"SELF-TEST FAIL: the `target` exclusion is not anchored — "
              f"reached {sorted(reached)}, expected {sorted(want)}")
        fails += 1
    return fails


def self_test() -> int:
    fails = 0
    positive_ok = 0
    negative_ok = 0

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        for name, control in POSITIVE_CONTROLS.items():
            case_dir = tmp_path / name
            case_dir.mkdir()
            _write_fixture(case_dir, control.files)
            violations, count, _missing = scan([case_dir])
            joined = "\n".join(violations)
            if count == 0:
                print(f"SELF-TEST FAIL: positive control {name!r} contributed "
                      f"zero manifests (fixture bug)")
                fails += 1
            elif not control.expect:
                print(f"SELF-TEST FAIL: positive control {name!r} declares no "
                      f"`expect` — a control asserting only that SOMETHING "
                      f"fired is vacuous")
                fails += 1
            elif not violations:
                print(f"SELF-TEST FAIL: known-positive control {name!r} was "
                      f"NOT denied")
                fails += 1
            else:
                absent = [e for e in control.expect if e not in joined]
                present = [f for f in control.forbid if f in joined]
                if absent or present:
                    print(f"SELF-TEST FAIL: known-positive control {name!r} "
                          f"was denied, but for the wrong reason")
                    for e in absent:
                        print(f"    expected but ABSENT:  {e!r}")
                    for f in present:
                        print(f"    forbidden but PRESENT: {f!r}")
                    print(f"    actual violations: {violations!r}")
                    fails += 1
                else:
                    positive_ok += 1

        for name, control in NEGATIVE_CONTROLS.items():
            case_dir = tmp_path / name
            case_dir.mkdir()
            _write_fixture(case_dir, control.files)
            violations, count, _missing = scan([case_dir])
            if count == 0:
                print(f"SELF-TEST FAIL: negative control {name!r} contributed "
                      f"zero manifests (fixture bug)")
                fails += 1
            elif violations:
                print(f"SELF-TEST FAIL: known-negative control {name!r} was "
                      f"DENIED: {violations}")
                fails += 1
            else:
                negative_ok += 1

        # #500 I3 (zero-manifest fail-closed): an empty root must FAIL, not
        # report OK. Output captured — this is an EXPECTED failure being
        # probed for, not a self-test failure (#500 Finding D).
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        violations, count, _missing = scan([empty_dir])
        if count != 0:
            print("SELF-TEST FAIL: empty-root fixture unexpectedly contributed "
                  "manifests (fixture bug)")
            fails += 1
        else:
            rc, captured = _quiet_scan_rc([empty_dir])
            if rc == 0:
                print("SELF-TEST FAIL: zero-manifest root was NOT treated as a "
                      "failure (I3 fail-open regression)")
                print(captured)
                fails += 1

        # #500 Finding A: a single missing root among several PRESENT,
        # CLEAN ones must still fail the whole scan, and must name the
        # missing root. Output captured for the same reason as above.
        clean_dir = tmp_path / "finding_a_clean"
        clean_dir.mkdir()
        _write_fixture(clean_dir, {"Cargo.toml": "[dev-dependencies]\n"})
        missing_root = tmp_path / "finding_a_DOES_NOT_EXIST"
        rc, captured = _quiet_scan_rc([missing_root, clean_dir])
        if rc == 0:
            print("SELF-TEST FAIL: a missing root among present ones was NOT "
                  "treated as a failure (Finding A regression)")
            print(captured)
            fails += 1
        elif str(missing_root) not in captured:
            print("SELF-TEST FAIL: missing-root failure did not NAME the "
                  "missing root")
            print(captured)
            fails += 1

        # Duplicate-name fix: OVERLAPPING scan roots must not read one manifest twice.
        # Since duplicate `[package].name` became a denial, a double-read
        # would manufacture a violation out of one innocent file — the
        # false-positive mirror of R1, introduced by R1's own fix.
        overlap_root = tmp_path / "overlap"
        (overlap_root / "inner").mkdir(parents=True)
        _write_fixture(
            overlap_root / "inner",
            {"Cargo.toml": '[package]\nname = "overlap-crate"\n'},
        )
        violations, count, _missing = scan([overlap_root, overlap_root / "inner"])
        if count != 1 or violations:
            print(f"SELF-TEST FAIL: overlapping scan roots read one manifest "
                  f"{count} times and produced {violations!r} — a nested root "
                  f"must not manufacture a duplicate-package-name denial")
            fails += 1

        # #506: a manifest that cannot be READ must be denied by a DENIED:
        # line, not by a traceback. Two shapes, one per exception family:
        # invalid UTF-8 bytes (UnicodeDecodeError), and a DIRECTORY named
        # `Cargo.toml`, which discovery returns and `read_text` refuses
        # (IsADirectoryError, an OSError).
        bad_utf8 = tmp_path / "unreadable_utf8"
        bad_utf8.mkdir()
        (bad_utf8 / "Cargo.toml").write_bytes(b'[package]\nname = "\xff\xfe"\n')
        dir_manifest = tmp_path / "unreadable_dir"
        (dir_manifest / "Cargo.toml").mkdir(parents=True)
        for case_dir, exc_name in (
            (bad_utf8, "UnicodeDecodeError"),
            (dir_manifest, "IsADirectoryError"),
        ):
            issue = _unreadable_manifest_issue(case_dir, exc_name)
            if issue:
                print(f"SELF-TEST FAIL: unreadable manifest ({exc_name}): {issue}")
                fails += 1

        # #515: the two REAL-TREE-ONLY assertions live in `run_real_scan`,
        # not `scan`, so no corpus control can reach them. Probe them
        # directly, both directions — a check nothing observes firing is
        # the vacuity this whole file exists to prevent.
        live = [
            (Path("bridge/Cargo.toml"), {"features": {FEATURE: []}}),
            (
                Path("consumer/Cargo.toml"),
                {"dev-dependencies": {"b": {"features": [FEATURE]}}},
            ),
        ]
        if find_feature_liveness_violations(live):
            print("SELF-TEST FAIL: feature-liveness check fired on a tree that "
                  "DOES declare and request the feature (false positive)")
            fails += 1
        if not find_feature_liveness_violations([(Path("x/Cargo.toml"), {})]):
            print("SELF-TEST FAIL: feature-liveness check did NOT fire on a "
                  "tree where the guarded feature is absent — a rename would "
                  "silently make every other check in this file vacuous")
            fails += 1
        if not find_feature_liveness_violations(live[:1]):
            print("SELF-TEST FAIL: feature-liveness check did NOT fire when the "
                  "feature is declared but NOTHING requests it from a "
                  "[dev-dependencies] edge — the placement rule then has no "
                  "subject and a green run proves nothing")
            fails += 1

        # An EXISTING root that contributes zero manifests while other roots
        # keep the aggregate non-zero (#515). `find_missing_roots` tests
        # `.exists()` only and the zero-count check is aggregate, so without
        # this an emptied crate tree drops coverage in silence.
        hollow = tmp_path / "hollow_root"
        hollow.mkdir()
        if not find_empty_roots([hollow], []):
            print("SELF-TEST FAIL: an existing-but-empty scan root was NOT "
                  "reported — coverage can be dropped silently")
            fails += 1
        if find_empty_roots([clean_dir], [clean_dir / "Cargo.toml"]):
            print("SELF-TEST FAIL: empty-root check fired on a root that DID "
                  "contribute a manifest (false positive)")
            fails += 1

        # ...and the WIRING of those two into `run_real_scan`. The three
        # probes above call the functions directly, so severing the
        # `violations.extend(...)` line would leave them green. `clean_dir`
        # holds a lone `[dev-dependencies]` manifest that declares no
        # feature at all, so liveness — and only liveness — must red it.
        rc, captured = _quiet_scan_rc([clean_dir])
        if rc == 0 or "guarded feature was renamed or removed" not in captured:
            print("SELF-TEST FAIL: the feature-liveness check is not WIRED "
                  "into run_real_scan — a tree with no `test-support` at all "
                  "scanned clean")
            print(captured)
            fails += 1

        # Same for the empty-root check. `hollow` is paired with a root that
        # DOES contribute, so the aggregate zero-manifest check cannot be
        # what reds it — only `find_empty_roots` can, which is what makes
        # this probe distinguish the wiring from its neighbours.
        _rc, captured = _quiet_scan_rc([clean_dir, hollow])
        if "contributed ZERO manifests" not in captured:
            print("SELF-TEST FAIL: the empty-root check is not WIRED into "
                  "run_real_scan — an existing-but-empty root alongside a "
                  "populated one dropped coverage silently")
            print(captured)
            fails += 1

        fails += _discovery_reach_issues(tmp_path)

        # The violations -> exit-1 wiring itself. Every corpus control calls
        # `scan()` directly, so deleting `fail = True` from `run_real_scan`'s
        # `if violations:` block would leave all of them green while the real
        # scan printed DENIED lines and exited 0 — the catastrophic shape.
        wiring = tmp_path / "exit_wiring"
        wiring.mkdir()
        _write_fixture(wiring, POSITIVE_CONTROLS["base_normal_dependency"].files)
        rc, captured = _quiet_scan_rc([wiring])
        if rc == 0:
            print("SELF-TEST FAIL: run_real_scan returned 0 despite violations "
                  "— the DENIED-but-exit-0 shape")
            print(captured)
            fails += 1
        elif "DENIED:" not in captured:
            print("SELF-TEST FAIL: run_real_scan failed without printing a "
                  "DENIED line, so CI would show no reason")
            print(captured)
            fails += 1

    # #511's class, in a file that reproduced it: control tables are dict
    # literals, so a duplicate label is silently last-wins and the printed
    # total simply shrinks. Count the textual entries and compare.
    declared = 0
    for module in sorted(CONTROLS_DIR.glob("*.py")):
        source = module.read_text(encoding="utf-8")
        declared += len(re.findall(r"^    \"[A-Za-z0-9_]+\": Control\(", source, re.M))
    if declared != len(POSITIVE_CONTROLS) + len(NEGATIVE_CONTROLS):
        print(f"SELF-TEST FAIL: {declared} `Control(` entries are declared in "
              f"source but only {len(POSITIVE_CONTROLS) + len(NEGATIVE_CONTROLS)} "
              f"survive in the dicts — a DUPLICATE LABEL was silently "
              f"last-wins, dropping a control with no other signal")
        fails += 1

    total_controls = len(POSITIVE_CONTROLS) + len(NEGATIVE_CONTROLS)
    if fails:
        print(f"test-support placement self-test: FAILED "
              f"({positive_ok}/{len(POSITIVE_CONTROLS)} positive, "
              f"{negative_ok}/{len(NEGATIVE_CONTROLS)} negative)")
        return 1
    print(f"test-support placement self-test: OK "
          f"({positive_ok + negative_ok}/{total_controls} controls: "
          f"{positive_ok} positive, {negative_ok} negative; plus 1 "
          f"zero-manifest, 1 missing-root, 1 overlapping-root, 2 "
          f"unreadable-manifest, 3 feature-liveness, 2 empty-root, 5 "
          f"discovery-reach, 3 wiring and 1 label-uniqueness check)")
    return 0
