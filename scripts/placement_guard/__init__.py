"""The `test-support` placement guard (#500), as a package (#506).

`scripts/check-test-support-placement.py` is the entry point and carries
the guard's full rationale, review history and LIMITS in its docstring;
this package holds the code it runs:

  - `config`   — the guarded feature, the dependency-section tuples and the
                 hardcoded scan roots.
  - `roots`    — which manifests a set of roots reaches, and which roots are
                 missing or empty.
  - `graph`    — dependency-key renames and the fixed-point closure of which
                 `[features]` keys reach the guarded feature.
  - `rules`    — the `find_*_violations` checks.
  - `scan`     — `scan()` over any manifest set, and `run_real_scan()`, which
                 adds the real-tree-only checks and the exit code.
  - `controls` — the `--self-test` fixture tables.
  - `selftest` — `self_test()`, which runs them plus the standalone checks.
"""
