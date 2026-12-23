"""Section SX -- one section's unexpected exception cannot abort the run.

WHY THIS EXISTS (#682). `main()` used to call `section.run()` with no `try`
and print its `FAIL:` lines only after the loop. A section that RAISED
therefore lost every `FAIL:` line already recorded, skipped every later
section -- REG included -- and left a bare traceback as the only output.
Mutation N4 showed it: with the Python depth check removed, Section RTV hit
`RecursionError` on a committed 2048-deep seed, and the run said nothing
about which section, or which rule, had gone.

`registry.run_sections` now guards each section. This section drives it over
a synthetic table and checks, against what actually ran:

  1. the raising section yields `FAIL: <title> (raised <ExceptionClass>)`;
  2. its traceback reaches stderr, since it is the only diagnostic;
  3. the sections after it still run, and an earlier failure's `FAIL:` line
     is kept, in table order;
  4. `KeyboardInterrupt` and `SystemExit` are not swallowed.

The fake drivers are local functions, not top-level `section*` ones, so REG's
discovery does not see them.
"""

from __future__ import annotations

import contextlib
import io


class _Planted(Exception):
    """The exception the raising fake driver throws; named so the FAIL line
    can be matched on its class rather than on any message text. A DIRECT
    `Exception` subclass on purpose: a guard narrowed to `RuntimeError` (which
    still catches N4's `RecursionError`) lets it escape and reds this section,
    where a `RuntimeError` subclass would pass."""


def section_section_exception_guard() -> tuple[bool, list[str]]:
    # Imported here: `registry` imports this module to register the driver.
    from conformance_lib.sections.registry import Section, run_sections

    ran: list[str] = []

    def driver(name: str, ok: bool):
        def run() -> tuple[bool, list[str]]:
            ran.append(name)
            return ok, [f"line from {name}"]
        return run

    def raiser() -> tuple[bool, list[str]]:
        ran.append("raiser")
        raise _Planted("planted by Section SX")

    table = (
        Section("A", "fake failing section", "", driver("failing", False)),
        Section("B", "fake raising section", "", raiser),
        Section("C", "fake passing section", "", driver("trailing", True)),
    )

    issues: list[str] = []
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            failed = run_sections(table)
    except Exception as exc:  # the guard is absent: say so, do not crash
        return False, [
            f"  FAIL: run_sections let {type(exc).__name__} escape -- "
            "no per-section exception guard"
        ]

    want = ["FAIL: fake failing section",
            "FAIL: fake raising section (raised _Planted)"]
    if failed != want:
        issues.append(f"  FAIL: failure lines {failed!r}, want {want!r}")
    if ran != ["failing", "raiser", "trailing"]:
        issues.append(f"  FAIL: drivers ran {ran!r}; a section after the raiser was skipped")
    if "line from trailing" not in out.getvalue():
        issues.append("  FAIL: the trailing section's output was not printed")
    if "_Planted: planted by Section SX" not in err.getvalue():
        issues.append("  FAIL: the raising section's traceback did not reach stderr")

    for exc_type in (KeyboardInterrupt, SystemExit):
        def interrupt(exc_type=exc_type) -> tuple[bool, list[str]]:
            raise exc_type()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                run_sections((Section("I", "fake interrupted section", "", interrupt),))
        except exc_type:
            pass
        else:
            issues.append(f"  FAIL: run_sections swallowed {exc_type.__name__}")

    if issues:
        return False, issues
    return True, [
        "  PASS 1: the raising section is named with its exception class",
        "  PASS 2: traceback on stderr; the trailing section still ran",
        "  PASS 3: an earlier failure's FAIL: line is kept, in table order",
        "  PASS 4: KeyboardInterrupt and SystemExit propagate",
    ]
