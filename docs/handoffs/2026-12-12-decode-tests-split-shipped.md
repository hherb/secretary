# NEXT_SESSION.md: `manifest/decode/tests.rs` split (#686)

Branch `fix/686-split-decode-tests`, in the main checkout (no worktree),
base `f576fb92` (`main`, the #820 merge).

At session start #818 (#811) had already merged, plus #819/#820 (the
techdebt-loop skills). Done at start: "closed in code" comment on #811;
local branch `fix/811-split-unlock-mod` deleted.

## (1) What shipped

| SHA | What |
|---|---|
| `f59b5649` | #686: `manifest/decode/tests.rs` (1408 lines) split into `decode/tests/`, plus citation updates. |
| next commit | ROADMAP entry and this handoff. |

**#686.** A directory module, split by role:

| File | Lines | Holds |
|---|---|---|
| `tests/mod.rs` | 46 | module doc (new layout paragraph), the shared imports, `mod` list |
| `tests/wipe.rs` | 166 | the two #547 wipe-count tests |
| `tests/rejection.rs` | 332 | negative paths (version, non-map, float, missing field, repeated keys, garbage) and #589's `top_level_duplicate_key_outranks_a_malformed_second_copy` / `a_manifest_missing_any_required_key_names_that_key` |
| `tests/canonicality.rs` | 357 | #572/#590: non-canonical rejection, peer-chosen cause, trailing bytes, dup-key precedence, forward-compat acceptance, and their builders |
| `tests/shapes.rs` | 384 | `non_canonical_shapes_are_each_rejected`, the five array sort disciplines, `unknown`-subtree tolerance |
| `tests/well_formed.rs` | 153 | the #666 precondition tests and `manifest_with_unknown_value` |

Each child is `use super::*;`, reaching the imports `mod.rs` keeps (which
itself still does `use super::*;` for `decode`). Every helper is used
only inside its own file, so no helper had to become shared.

Done as for the earlier splits: a scratchpad script (not committed)
copied line ranges of `git show HEAD:…/decode/tests.rs`, asserting each
boundary's first line and that every unclaimed line is blank. **It had an
off-by-one**: the last range ended at 1407 and dropped the closing `}`
(line 1408); the coverage check shared the bound, so it passed. rustfmt
caught it as an unclosed delimiter. Fixed by appending the brace and then
diffing `well_formed.rs` against `sed -n 1259,1408p` of the original
(identical). Then checked as a line multiset: the only differences are
module docs, `mod`/`use` lines, blanks, and two intra-doc links in
`rejection.rs` deepened to `super::super::{entries,slot}`.

Citations repointed: CLAUDE.md (two), memory-hygiene memo
(`decode/tests/wipe.rs:69`), `canonical/mod.rs`, `sentinel.rs`,
`entries/tests.rs` (five, one an assert message), `test_support/mod.rs`,
`record/error.rs`, `record/tests/forward_compat.rs`, the canonicality KAT
helpers `assert.rs` / `cases.rs`, and conformance `scanner.py` (two).
Lines were broken by hand rather than reflowed, to keep the diff small.
Left: `encode/tests.rs:355` and `test_support/mod.rs:57` name the
`decode::tests` module, which still exists.

**Gates** (by exit code):

- Lib test-name set: 738 before and after; identical once the new
  `<role>::` segment is stripped.
- `cargo test --release --workspace --no-fail-fast`: 2450 passed, 0 failed.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates.
- `uv run core/tests/python/conformance.py` (PASS); payload and
  secret-slot guards (OK).
- `spec_test_name_freshness.py` exits 1 with 102 unresolved citations,
  and does exactly the same on `main`: pre-existing, not a CI gate,
  tracked by #642 / #607 (count recorded on #642).
- Not run: conformance KAT runners, mutation harness, differential replay
  (no codec or FFI change).

**#813 re-measured** (handoff item 3): its five files and counts are
unchanged (885 / 666 / 537 / 518 / 502); the only other `core/src` file
past 500 is `encode/tests.rs` (620, #630). Nothing untracked. Recorded as
a comment on #813.

## (2) What is next

1. **Open and merge this PR.** Acceptance: all required checks green. Then
   comment "closed in code" on #686.
2. **#630 `manifest/encode/tests.rs`** (620). Test-only, so the
   acceptance is the same as #686: test-name set diff, every file under
   500, line-multiset check. **Make the coverage check run to the file's
   LAST line** (assert `claimed ∪ blank == 1..=len`), not to a hand-typed
   bound; that is what let #686's dropped brace through.
3. **#813, per file:** `entries/tests.rs` 885, `canonical/value/tests.rs`
   666, `classify/tests.rs` 537. `crypto/kem.rs` 518 and `vault/mod.rs`
   502 are barely over; decide whether they are worth a split (the issue
   allows "fine as-is").
4. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
5. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- None in code: no production file changed; only test code moved and
  comments were edited.
- **The techdebt loop has not been triaged here.** Its last run
  (`~/.secretary-loop/run-20261210-112336`) stopped "dry": no `loop:*`
  labels exist on this repo. Running `/techdebt-loop --dry-run` would
  label all 257 open issues; that is your call. (The `techdebt-loop.sh`
  process running at session start was cairn-ehr's, not this repo's.)
- `spec_test_name_freshness.py` has 102 unresolved citations on `main`
  (90 when #642 was filed). Not a gate; #642 / #607 track it.
- Carried over: CodeQL alerts from the recent moves may re-report at new
  paths (triage is yours); #616's 0.20 s failure mode is unfixed; remote
  branch `origin/fix/802-dalek-curve25519-advisory` still exists;
  `scripts/ci_wiring/rules.py`'s two ruff findings (not a gate); the #728
  strip/`ld` root cause is upstream; `sync/prepare.rs` is 483 lines.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/686-split-decode-tests, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/686-split-decode-tests --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib manifest::decode::tests
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#686, then start #630.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
