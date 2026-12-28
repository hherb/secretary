# NEXT_SESSION.md: a successor settings block is hidden from the block list (#1019)

Branch `fix/1019-hide-successor-settings-block`, in the main checkout (no
worktree), base `dd66348b` (`main`, the #1022 merge).

## (0) State at session start

The previous baton was current: PR #1022 (#1017, #1018) had merged as
`dd66348b`, `main` was clean and no PR was open. Its item 1 is done: both
issues carry a "closed in code" comment. This session is its item 2, #1019.

The scheduled `Dependency audit` run of 2026-12-28 failed on `main`. It is
tracked by #798 (see section 3).

Tracker now: 118 open issues (117 at session start, plus #1024).

| Label | Count |
|---|---|
| `loop:ready` | 2 (#1017, #1018, both fixed; yours to close) |
| `loop:blocked` | 11 |
| `loop:needs-human` | 89 |
| `loop:epic` | 6 |
| no `loop:*` label | 10 (#1007-#1011, #1014, #1019, #1021, #1023, #1024) |

## (1) What shipped

| SHA | What |
|---|---|
| `c7db4ac9` | #1019: the fix, its tests, the binding READMEs, README and ROADMAP. |
| `ce289582` | Review fixes: the 16-uuid range is pinned, two stale sentences corrected. |
| the commit after it | This handoff. |

**The problem.** The app keeps its settings in a vault block with a fixed
uuid. When that block was purged, or cannot be restored, settings move to a
successor uuid (#771). Desktop, iOS and Android hid only the first uuid, so a
successor was listed as a user block. A login moved into it was dropped,
without a tombstone, by the next settings write.

**The fix.** `BlockSummary` has a new field, `is_app_settings_block`. The
bridge sets it from the uuid (`settings/schema.rs::is_settings_block_uuid`,
the first 16 uuids of the series), and uniffi and pyo3 project it. The three
clients filter on it. The two mobile copies of the uuid constant are gone.

The issue proposed deciding this from the trash entries that led to a
successor. That fails once the first block is restored: its entry is gone, and
the successor would be listed again. Checking the uuid alone needs no
manifest. `a_settings_block_is_recognised_by_uuid_alone` pins it.

**Also fixed, on desktop.** Restoring a trashed settings block from the trash
list worked but reported an internal error, because `block_summary_for` left
the settings block out. The exclusion is removed; the list itself still hides
the block.

**Mutations** (`scripts/mutate.py`, exit 0, tree restored; run on
`c7db4ac9`). All five `RED_AS_EXPECTED`, live by artifact:

| Mutation | Gate | Reds |
|---|---|---|
| only the first uuid recognised | `cargo test -p secretary-ffi-bridge --test settings` | `a_settings_block_is_recognised_by_uuid_alone`, `write_after_the_settings_block_was_trashed_reuses_or_succeeds_it` |
| only successors recognised | same | `a_settings_block_is_recognised_by_uuid_alone` |
| recognised by name | same | same |
| desktop list does not filter | `cargo test -p secretary-desktop --test ipc_integration restoring_a_trashed` | `restoring_a_trashed_settings_block_succeeds_and_keeps_it_unlisted` |
| desktop summary lookup excludes the block again | same | same |

**Review.** One review agent read the diff and every consumer of block
summaries. No functional finding. It found that the bound of 16 was not
pinned, two stale sentences and two paragraphs not reflowed; all fixed.

**Gates** (by exit code, all 0). On the tree of `c7db4ac9`:

- `cargo test --release --workspace` (2571 passed, 0 failed, 27 ignored),
  clippy with and without `--tests`, `cargo build --release --workspace`,
  fmt, both rustdoc forms.
- ffi-py pytest, both conformance runners, `pnpm test` in `desktop/`.
- iOS and macOS: `swift test` for `SecretaryVaultAccess` and `SecretaryKit`
  (over a rebuilt xcframework), `build-macos-app.sh`, `build-app.sh`.
- Android: `:vault-access:test testDebugUnitTest :app:assembleDebug`, and the
  instrumented tests compile.
- The payload, test-support, ci-wiring, secret-slot and both log guards.

On `ce289582` (comments, docs and one unit test): the bridge's tests, clippy,
fmt, rustdoc with private items and the payload guard.

Not run: Android instrumented tests (no device attached) and any on-device
look at the lists.

**Filed:** #1024, `block_summaries()` is documented as sorted, but a block
added in the session is listed last until the next open.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #1019, and close #1017 and #1018 if you agree.
2. **#1008, #1010, #1014, #1024** are implementable as written. #1008 first:
   a sync "keep local" can be undone by a later merge, so a user's explicit
   choice is lost. Acceptance is in each issue. (#1010 adds the
   emptied-tombstone warning on iOS, macOS and Android; #1014 splits
   `test_smoke.py`.)
3. **#1012: an omitted live record is removed with no tombstone.** Needs
   your ruling first. If the ruling is "tombstone it", the change sits in
   `BlockInput::into_block_plaintext`. Acceptance for that ruling: an
   update that omits a live record leaves it tombstoned at the write
   clock, and a merge against a peer's live copy keeps it deleted.
4. **#753: the open-time §10 check skips a corrupt or mismatched
   sync-state file silently.** Needs your ruling on the fail direction (the
   repair path already fails closed, #384). Security-relevant: rollback
   detection is off at open while the file stays bad. **#754** is its
   neighbour.
5. **#798: the dependency audit** (section 3).
6. **Manual GUI pass** (needs you at the devices; carried over):
   - Android: give a block a blank name, then cancel the dialog. The banner
     reads "That change can't be made. Check what you entered and try
     again." (#1017; hidden behind the dialog until then, #1023.)
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
   - Delete a record, restore it, sync against a second device. The fields
     are still there on both. (#769.)
7. **#1007, #1011** need a ruling. **#1021** needs one decision first: what
   a purged entry becomes when its block is trashed. **#1023** needs a small
   UI choice (check the name in the dialog, or close it).
8. **The rest of `loop:needs-human`.** The ones that are spec rulings:
   #833, #797, #668, #693, #580, #1000.

## (3) Open decisions and risks

- **The dependency audit fails on `main`** on two denied warnings: `tao`
  0.35.3 (RUSTSEC-2026-0717, a null dereference when no X11 display opens;
  fixed in 0.37.2) and `field-offset` 0.3.6. Not looked into this session. It
  needs a dependency bump or an accepted entry in `.cargo/audit.toml`.
- **A login that already sits in a successor settings block is now
  invisible**, and the next settings write still drops it (#1012). Only a
  build made between #1020 and this PR could list such a block; the one
  release, v0.1.0, predates both.
- **Recognition stops at 16 settings uuids.** Each step needs the settings
  block to be purged or damaged, and the clients hide it. Commented at the
  constant.
- **The trash lists still show a trashed settings block** (#945), and the
  bridge still finds the settings block by name (#947). Both wait on you.
- Carried over, unchanged:
  - Refusing an insert over a trashed uuid (rather than clearing the trash
    entry) was a recommendation, not your ruling. §11.6 supports it.
  - The successor-uuid scheme has to stay as it is once released. It is
    documented in the bridge only.
  - A peer on an older build can still write a uuid into both lists, or a
    repeated record uuid. Nothing on the read side rejects either.
  - Edit and delete still stamp the raw wall clock (#1011, #1007); records
    restored by a build before #769 still hold dead fields (#1009).
  - Both Android banner sentences from #1017 are agent wording.
  - #666 is "mostly fixed" (`c98e932d`); the residue is
    `UnknownValue::from_canonical_cbor` not running the walk.
  - Two stale detached worktrees under `.claude/worktrees/`, not touched.
  - `crypto/kem.rs` is 518 lines, the only `core/src` file past 500.
  - `spec_test_name_freshness.py` is not a gate (#642 / #607).

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/1019-hide-successor-settings-block, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/1019-hide-successor-settings-block --json number -q '.[0].number')"
cargo test --release -p secretary-ffi-bridge --test settings
cargo test --release -p secretary-desktop --test ipc_integration restoring_a_trashed
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#1019, then start item 2 (#1008).

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
