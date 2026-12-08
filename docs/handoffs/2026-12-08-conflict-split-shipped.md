# NEXT_SESSION.md: `vault/conflict.rs` split (#810)

Branch `fix/810-split-conflict`, in the main checkout (no worktree), base
`1b08d911` (`main`, the #815 merge).

At session start #815 (#809) had already merged. Done at start: "closed in
code" comment on #809; local branch `fix/809-split-orchestrators` deleted.

## (1) What shipped

| SHA | What |
|---|---|
| `a82ba028` | #810: `vault/conflict.rs` (2114 lines) split into `vault/conflict/`, plus citation updates. |
| next commit | ROADMAP entry and this handoff. |

**#810.** Layout, by role:

| File | Lines | Holds |
|---|---|---|
| `conflict/mod.rs` | 70 | module doc (new "Layout" section), `mod` lines, re-exports (every `crate::vault::conflict::*` path unchanged) |
| `conflict/clock.rs` | 187 | `ClockRelation`, `clock_relation`, `merge_vector_clocks`, `tick_for_device` |
| `conflict/record.rs` | 285 | `FieldCollision`, `MergedRecord`, `merge_record`, private `TombstoneOutcome`, `clamp_death_clock`, `decide_tombstone` |
| `conflict/record/rules.rs` | 195 | `merge_fields_with_staleness`, `lww_picks_local`, `value_lex_cmp`, `merge_record_type`, `merge_tags` |
| `conflict/unknown.rs` | 73 | `merge_unknown_map` (shared by both merges) |
| `conflict/block.rs` | 194 | `RecordCollision`, `MergedBlock`, `merge_block`, `concurrent_merge_plaintext`, `merge_block_name` |
| `conflict/error.rs` | 33 | `ConflictError`, `conflict_to_vault_error` |
| `conflict/test_support.rs` | 47 | `#[cfg(test)]` fixtures `entry`, `rfield`, `rec`, `pt` |
| `conflict/clock/tests.rs` | 151 | clock relation and vector-clock merge tests |
| `conflict/record/tests.rs` | 166 | field LWW and tombstone tie-break tests |
| `conflict/record/tests/metadata.rs` | 353 | metadata and death-clock clamp tests |
| `conflict/record/tests/death_clock.rs` | 212 | commutativity sanity and §11.3 staleness-filter tests |
| `conflict/block/tests.rs` | 214 | `merge_block` tests |

**One design choice:** `rules.rs` is a CHILD of `record`, not a sibling, so
the private `TombstoneOutcome` (which `merge_tags` takes) keeps its
visibility. The three helpers `record.rs` calls (`merge_fields_with_staleness`,
`merge_record_type`, `merge_tags`) are `pub(super)`; `lww_picks_local` and
`value_lex_cmp` stay private. `ConflictError` moved to `error.rs` behind a
`pub use`; `VaultError::Conflict` names it bare, so the payload guard still
passes (the #625 re-export trap needs a path-qualified payload).

Done as for #556 / #563 / #809: a scratchpad script (not committed) copied
line ranges of `git show HEAD:core/src/vault/conflict.rs`, asserting each
range's first and last line and that every unclaimed line is an import,
banner, blank or the test-module frame (it caught an off-by-one on the last
test range before anything was written). Checked as a line multiset: the
only differences are `use`/`mod` lines, module docs, removed banners,
`pub(super)` on moved helpers, `super::super::VaultError` in `error.rs`, and
five `[merge_block]` doc links made explicit (`(super::merge_block)`).

Comment fixes made in the same commit: `record.rs`'s "helpers below" now
name `rules.rs`; `rules.rs` cited a nonexistent `merge_fields_lww` (now
`merge_fields_with_staleness`); `clock.rs` named `super::orchestrators`
for `tick_clock` (now `vault::orchestrators::resign`); the module doc's
"merge functions land in subsequent commits" (long false) now names them.

Citations updated: CLAUDE.md (merge layer), README status row, payload
allowlist (`conflict/error.rs`, `conflict/clock.rs:25`),
`docs/crypto-design.md` §11 and `docs/threat-model.md` (file pointers only,
no normative text), clean-room `merge/__init__.py` and `merge/records.py`
docstrings, `core/tests/{conflict,convergence,sync_pass_kat}.rs`,
`cli/tests/sync_pass_integration.rs` (two) and the bridge's
`edit/rebuild.rs`. Left: `trash_merge.rs`'s "`conflict.rs` is already
large" (history), `convergence_kat_gen.rs`'s "conflict.rs" (means
`tests/conflict.rs`), handoffs and audits.

**Gates** (by exit code):

- Lib test-name set: 738 before and after; the 53 conflict test names are
  identical, now under `conflict::{clock,record,block}::tests` (and
  `record::tests::{metadata,death_clock}`).
- `cargo test --release --workspace --no-fail-fast`: 2450 passed, 0 failed
  (the #616 flaky watcher test passed this run).
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates (public and
  `--document-private-items`).
- `uv run core/tests/python/conformance.py` (PASS); payload, secret-slot
  and test-support-placement guards (all OK).
- Not run: conformance KAT runners (no FFI change), mutation harness,
  differential replay (no codec change).

## (2) What is next

1. **Open and merge this PR.** Acceptance: all required checks green. Then
   comment "closed in code" on #810.
2. **Next split: #543 `unlock/bundle.rs`** (2065 lines; the issue title
   still says 986). Needs a role design first. Same acceptance as
   #556/#563/#809/#810: every file under 500, verbatim move checked as a
   line multiset, test-name set diffed, golden vault and conformance green,
   payload guard and both rustdoc gates before committing. Bundle is
   secret-bearing: re-check the memory-hygiene memo's rows and the
   secret-slot guard's allowlist for `unlock/bundle.rs` line citations.
   Then #811 `unlock/mod.rs` (671), #686, #630, #813.
3. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
4. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- None new in code: production bodies are unchanged; the CRDT proptests,
  conflict KAT, golden vault and conformance all pass.
- No visibility widened outside `vault::conflict` (the `pub(super)` helpers
  are visible inside `conflict::record` only).
- Carried over: CodeQL alerts from the #809 move may re-report at new
  paths (triage is yours); #616's 0.20 s failure mode (comment on the
  issue) is unfixed; remote branch `origin/fix/802-dalek-curve25519-advisory`
  still exists; `scripts/ci_wiring/rules.py`'s two ruff findings (not a
  gate); the #728 strip/`ld` root cause is upstream; `sync/prepare.rs` is
  483 lines.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/810-split-conflict, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/810-split-conflict --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib vault::conflict
uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#810, then start #543.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
