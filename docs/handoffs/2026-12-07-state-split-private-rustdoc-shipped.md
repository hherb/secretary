# NEXT_SESSION.md: `sync/state.rs` split (#626) and the private-item rustdoc gate (#799)

Branch `fix/626-split-sync-state`, in the main checkout (no worktree), base
`78679f48` (`main`, the #801 merge for #728).

At session start #801 had merged. Its local branch was deleted, and #728 got
its "closed in code" comment.

## (1) What shipped

| SHA | What |
|---|---|
| `fefcba18` | #626: `state.rs` 570 -> 371. `cbor_tests` moved verbatim (dedented one level) to `core/src/sync/state/cbor_tests.rs`, declared from `state.rs`. |
| `00978736` | #799: the 20 `--document-private-items` warnings in `secretary-core`, doc text only. |
| `07b6b54f` | #799: the 13 warnings in the FFI bridge, ffi-py and ffi-uniffi; a second step in `rust-lint.yml`'s `doc` job; its `REQUIRED_STEPS` row; CLAUDE.md's command block. |
| `984f880e` | ROADMAP entries, a stale line cite in the memory-hygiene memo (`state.rs:107` -> `:145`), and this handoff. |
| next commit | PR #804 review fixes, below. |

**#626.** Only the codec test module moved. Types, validator and codec stay
in `state.rs`, so the test paths (`sync::state::cbor_tests::*`) and every
doc citing a `state.rs` line number still hold. The `#602` scoping comment
on `to_canonical_cbor` is untouched, as the issue asked.

**#799.** Fix shapes: `Self::` on method links; code spans for links from a
public item (including a public `impl From<CanonicalError>`) to a
`pub(crate)` item, for `#[cfg(test)]`-only items, and for private items in
other modules; full paths for `SecretValueTree`, `SigRole::Manifest` and
`IdentityBundle`; shorthand where an explicit target was redundant; four
`[[memory]]` markers removed. The CI gate decision (open in the last
handoff) was taken: **gate it**, as a second step in the same job. The
public step stays as a backstop: every warning seen so far also fires in
the private pass (a public item linking to a private one warns in both,
measured on 1.97.0), but rustdoc does not promise a superset.

**PR #804 review round.** The first version said the two passes were not
supersets of each other because a public-to-private link "warns only in the
public pass"; a probe crate exits 101 in both modes, so that reason was
false and is corrected in the workflow comment, CLAUDE.md, ROADMAP and here.
The FFI warning count was 13, not 14 (bridge 7, ffi-py 4, ffi-uniffi 2,
measured on the merge-base), so 33 in all. Also: the edited doc paragraphs
were reflowed, `namespace/mod.rs`'s `super::repair::convert_approvals`
became `repair::convert_approvals` (`super` there is the crate root), the
ffi-py `purge.rs`/`retention.rs` headers point at `settings.rs` again for
why `skip_from_py_object` matters, and `ci_wiring/selftest.py` gained
control P30 (a required command only extended). A required command is a
prefix of another row's (the public rustdoc step of the private one, each
guard of its `--self-test` twin), and no control caught a prefix match:
`==` -> `startswith` in `rules.py` left the self-test 44/44 green. P30 reds
that mutation.

**Gates** (by exit code):

- `secretary-core --lib` test-name set: 738 before and after, `diff` empty.
  `sync::state` tests: 13 passed.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` and the same
  with `--document-private-items`: both exit 0 (macOS).
- `cargo clippy --release -p secretary-core --tests -- -D warnings`,
  `cargo fmt --all --check`, `actionlint`, `check-ci-wiring.py`
  (`--self-test` 45/45 after the review round, then 24 steps),
  `check-secret-slot-hygiene.sh`: exit 0.
- Negative control: deleting the new CI step reds `check-ci-wiring.py`
  (`no_step`, exit 1); restore verified by sha256.
- Not run: the full `cargo test --release --workspace` sweep (one test
  module moved, the rest is comments and CI YAML), the conformance runners.

README.md needed no change (it does not describe the doc gate).

## (2) What is next

1. **Merge this PR.** Acceptance: all 25 required checks are green. The new
   step runs inside the existing `cargo doc (deny warnings)` contexts, so no
   ruleset change is needed. **Watch the Linux leg**: rustdoc documents only
   cfg-active code, and the private form was measured on macOS only. A
   Linux-only warning there is a real finding; fix it in this PR. Then
   comment on #626 and #799 that they are closed in code.
2. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
3. **Next split candidates**, if continuing the 500-line census: run
   `find core/src -name '*.rs' | xargs wc -l | sort -n | tail` and pick from
   the tracked family (#556 / #563 / #603 / #625). Acceptance per file: a
   verbatim move, test-name set unchanged, line cites updated.
4. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- **Linux leg of the private rustdoc pass is unmeasured** (see item 1).
- **The new step costs one more rustdoc pass per OS** in the `doc` job.
  Dependencies' metadata is reused; only the workspace crates are
  re-documented.
- **`scripts/ci_wiring/rules.py` carries two pre-existing ruff findings**
  (TRY004, I001). Identical on `78679f48`; ruff is not a gate here.
  Neither is a defect: the `ValueError` TRY004 flags is the one `run_check`
  catches at `rules.py:233` for a malformed workflow, and I001 only wants a
  lazy import wrapped.
- Carried over from #728: the strip/`ld` root cause is upstream and
  unreported; release executables carry the same LINKEDIT layout.
- **`prepare.rs` is 483 lines**, 17 under the threshold.
- Carried over from #788 / #790 and earlier: see
  `docs/handoffs/2026-12-06-ffi-runner-strip-shipped.md` section (3); none
  changed this session.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/626-split-sync-state, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/626-split-sync-state --json number -q '.[0].number')"
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --document-private-items
cargo test --release -p secretary-core --lib sync::state
```

If the PR has merged, switch to `main`, pull, delete the branch, then start
the next item.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
