# NEXT_SESSION.md: `canonical/value.rs` split (#603)

Branch `fix/603-split-canonical-value`, in the main checkout (no worktree),
base `d9d9d7e5` (`main`, the #804 merge for #626 / #799).

At session start #804 had merged (all required checks green, so the Linux
leg of the private rustdoc pass is clean). Done at start: "closed in code"
comments on #626, #799 and #802 (#802 was fixed by #803, `3717e874`, and had
no comment); local branches `fix/626-split-sync-state` and
`fix/802-dalek-curve25519-advisory` deleted, the latter's worktree
`.worktrees/fix-802-dalek` removed (clean, squash-merged). The remote branch
`origin/fix/802-dalek-curve25519-advisory` still exists; delete it with
`git push origin --delete fix/802-dalek-curve25519-advisory` if wanted.

## (1) What shipped

| SHA | What |
|---|---|
| `83a63a02` | #603: `value.rs` 1082 -> 414. The inline `mod tests` moved to `core/src/vault/canonical/value/tests.rs` (667 lines), declared from `value.rs`. |
| next commit | ROADMAP entry and this handoff. |

**#603.** The issue suggested `value/mod.rs` + `value/tests.rs`. Taken
instead: #626's shape, `value.rs` kept in place plus a `value/tests.rs`
sibling. The module path is the same either way, and keeping the file
means no doc citing `canonical/value.rs` (CLAUDE.md x2, the memory-hygiene
memo x2, `record.rs` x2) has to change. The move is verbatim: the new file
equals `git show d9d9d7e5:core/src/vault/canonical/value.rs | sed -n
'415,1081p'` dedented by four spaces, except one `to_canonical_vec(&map)
.expect(..)` call rustfmt re-joined onto one line once it fit. Doc edits:
four "in this file's own test module below" pointers in `value.rs` now
name `value/tests.rs`, and `manifest/encode.rs`'s
`` `core/src/vault/canonical/value.rs:374` `` cite (already stale: line
374 was a comment, the test was at ~669) now names `value/tests.rs`
without a line number.

**Gates** (by exit code unless stated):

- `secretary-core --lib` test-name set: 738 before and after, `diff`
  empty. `canonical::` tests: 53 passed.
- `cargo fmt --all --check` (after applying the one re-join), `cargo clippy
  --release -p secretary-core --tests -- -D warnings`.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, with and
  without `--document-private-items` (macOS; read off the final
  `Generated` line, not an explicit exit code).
- Not run: the full workspace sweep (one test module moved, the rest is
  comments), conformance runners, mutation harness.

README.md needed no change.

## (2) What is next

1. **Merge this PR.** Acceptance: all 25 required checks green. Then
   comment on #603 that it is closed in code.
2. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
3. **Next split candidates** (500-line census, `find core/src -name '*.rs'
   | xargs wc -l | sort -n | tail`): `identity/card.rs` 1588 (#625),
   `vault/record.rs` 3059 (#556), `vault/block.rs` 3342 (#563). These are
   bigger than the test-module-only moves so far: check how much of each
   is production code before choosing a shape (`grep -n '^#\[cfg(test)\]'`
   gives the split point). If the production part alone is over 500, the
   split needs a design (which items go where), not just a move.
   Acceptance per file: a verbatim move, test-name set unchanged, line
   cites updated. Untracked but over 500 too: `vault/orchestrators.rs`
   3011, `vault/conflict.rs` 2114, `unlock/bundle.rs` 2065,
   `unlock/mod.rs` 671 (check for an issue before filing).
4. **New: #806**, eight dev-scope npm Dependabot alerts (`cross-spawn`,
   one critical; `minimatch`) in `desktop/` and `browser/extension/`
   lockfiles, raised 2026-12-06 and seen on this session's push.
5. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- None new. `value.rs` production code was untouched.
- Carried over: `scripts/ci_wiring/rules.py`'s two pre-existing ruff
  findings (TRY004, I001; not a gate, not defects); the #728 strip/`ld`
  root cause is upstream and unreported; `sync/prepare.rs` is 483 lines.
  See `docs/handoffs/2026-12-07-state-split-private-rustdoc-shipped.md`
  section (3) and its predecessors.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/603-split-canonical-value, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/603-split-canonical-value --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib canonical::
```

If the PR has merged, switch to `main`, pull, delete the branch, then start
the next item.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
