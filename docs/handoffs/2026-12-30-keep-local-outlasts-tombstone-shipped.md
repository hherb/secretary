# NEXT_SESSION.md: a keep-local decision outlasts the tombstone it rejects (#1008)

Branch `fix/1008-keep-local-outlasts-tombstone`, in the worktree
`.worktrees/mut1008`, base `95f81503` (`main`, the #1025 merge).

## (0) State at session start

The previous baton was current: PR #1025 (#1019) had merged as `95f81503`,
`main` was clean and no PR was open. Its item 1 is done: #1017, #1018 and
#1019 each carry a "closed in code" comment and are yours to close. This
session is its item 2, starting with #1008.

**The main checkout still holds an unfinished copy of this work.** It is on
`fix/1008-keep-local-resurrects` at `e435b17c`, with the content of `af0ccb7c`
uncommitted. The session's working directory moved to the worktree part-way,
so the rest was committed there. Nothing in that copy is missing from this
branch; section 4 has the check and the cleanup.

Tracker now: 119 open issues (118 at session start, plus #1026).

| Label | Count |
|---|---|
| `loop:ready` | 2 (#1017, #1018, both fixed; yours to close) |
| `loop:blocked` | 11 |
| `loop:needs-human` | 89 |
| `loop:epic` | 6 |
| no `loop:*` label | 11 (#1007-#1011, #1014, #1019, #1021, #1023, #1024, #1026) |

## (1) What shipped

| SHA | What |
|---|---|
| `e435b17c` | #1008: the fix, its tests, README, ROADMAP and CLAUDE.md. |
| `af0ccb7c` | Review fixes (below). |
| `b0fbb0db` | This handoff. |
| the commit after it | Second review's fixes (below), and this handoff updated. |

**The problem.** When another device deletes a record you edited, sync asks
whether to keep yours. "Keep" wrote the local record back with its old clock,
older than the deletion. If the deleting device then changed anything else in
that block before syncing, the next merge deleted the record again, in one
merge direction without asking.

**The fix.** `KeepLocal` is now a new edit made after the deletion
(crypto-design §11.3): the record and every field the deletion covers are
clocked past it, by the merging device. The rule is the one #769 uses for a
restore, so its helpers moved from the bridge to
`core/src/vault/conflict/live_write.rs`, and the merge's staleness filter, the
sync commit and the bridge share one copy.

**Half of #763 is fixed with it.** With three or more copies, the prompt can
name a deletion that a newer live edit has already beaten. "Keep" then wrote
the older local copy over that edit. The newer edit now stays.

**Review.** One agent read the diff; no blocker. Fixed in `af0ccb7c`:

- A live merged record that does not carry the death clock (kept by an older
  build, then edited) lost its older fields at the next merge.
- A block adopted from another device and left unchanged by the decision was
  ticked, which §11.2 says not to do.
- Comments that described the old behaviour, in five files.
- A dropped test import that broke the bridge's test build.
- `apply.rs`'s unit tests moved to `apply/tests.rs`.

**Second review** (`/finalcheck`, three agents). One regression this PR had
introduced, now fixed: with three concurrent copies, where the third device
edited one field after the deletion, "keep" lost every field last written
before the deletion (a login kept only its new password). Those fields now
come back from the local copy, clocked past the deletion. Where the merge
adopted one copy whole, a field that copy lacks stays gone, because its writer
had seen it. Also added: three tests and an assertion for gaps the review's
mutations found, and corrected comments in `draft.rs`, `live_write.rs`, the CLI
and ROADMAP. The mutation results for this round are in the PR description.

**Mutations** (`scripts/mutate.py`, on an exported copy of `af0ccb7c`). Twelve,
all live by artifact. Eleven red as expected under
`--lib --test sync_keep_local --test sync_merge_tick`. The twelfth, removing
the block tick altogether, is green under that gate and red under the full
`secretary-core` suite: three tests in `sync_merge_write.rs` pin it
(`a_keep_local_ticks_the_merging_device_once_per_block` and two others).

**Gates** (by exit code, all 0, on `af0ccb7c`; the second review's commit
re-ran the workspace tests (2587 passed, 0 failed, 27 ignored), the replay,
clippy, fmt, rustdoc, `conformance.py` and the payload, test-support,
ci-wiring and secret-slot guards; CI ran the rest):

- `cargo test --release --workspace` (2583 passed, 0 failed, 27 ignored),
  `cargo build --release --workspace`, the differential replay, clippy with and
  without `--tests`, fmt, both rustdoc forms.
- ffi-py pytest (144 passed), both conformance runners (38/38 each),
  `conformance.py`.
- The payload, test-support, ci-wiring, secret-slot and lean-binding guards.

Not run: the desktop, iOS and Android builds and suites. No client code and no
FFI signature changed.

**Filed:** #1026, the veto reads a different death clock from the merge when a
foreign writer's tombstone has two clocks that disagree.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #1008, and close #1017, #1018 and #1019 if you agree.
2. **#1010, #1014, #1024** are implementable as written; acceptance is in each
   issue. (#1010 adds the emptied-tombstone warning on iOS, macOS and Android;
   #1014 splits `test_smoke.py`; #1024: `block_summaries()` is documented as
   sorted but lists a block added in the session last.) **#1026** is small.
   Acceptance: a tombstone whose `last_mod_ms` is after the local edit is
   offered as a veto whatever its `tombstoned_at_ms` says, and a kept record
   survives the next merge with it.
3. **#763, what is left: should the prompt appear at all** when the merged
   record is live? Needs your ruling. "Keep" there now
   keeps the newer edit plus the local copy's other fields; "accept" leaves
   the record live, because the merge had already decided so.
4. **#1012: an omitted live record is removed with no tombstone.** Needs
   your ruling first. If the ruling is "tombstone it", the change sits in
   `BlockInput::into_block_plaintext`. Acceptance for that ruling: an
   update that omits a live record leaves it tombstoned at the write
   clock, and a merge against a peer's live copy keeps it deleted.
5. **#753: the open-time §10 check skips a corrupt or mismatched
   sync-state file silently.** Needs your ruling on the fail direction (the
   repair path already fails closed, #384). Security-relevant: rollback
   detection is off at open while the file stays bad. **#754** is its
   neighbour.
6. **#798: the dependency audit** (section 3).
7. **Manual GUI pass** (needs you at the devices; carried over):
   - Two devices: edit a record on A, delete it on B, sync, and choose "keep"
     on the device that asks. Change another record of that block on B before
     it syncs, then sync both. The record is still there on both. (#1008, new.)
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
8. **#1007, #1011** need a ruling. `KeepLocal` is now a third writer that
   follows the rule #1007 asks to have written into §11.3. **#1021** needs one
   decision first: what a purged entry becomes when its block is trashed.
   **#1023** needs a small UI choice (check the name in the dialog, or close
   it).
9. **The rest of `loop:needs-human`.** The ones that are spec rulings:
   #833, #797, #668, #693, #580, #1000.

## (3) Open decisions and risks

- **A keep now beats a third device's older edit.** An edit made on another
  device before the deletion, and not yet synced, loses to the kept record at
  the next merge without a prompt. §11.3 prescribes this, and a restore has
  the same cost (#769). Stated in ROADMAP.
- **Records kept by an older build** still carry the old clock and can still
  be deleted again, until they are edited or kept once more.
- **The dependency audit fails on `main`** on two denied warnings: `tao`
  0.35.3 (RUSTSEC-2026-0717, a null dereference when no X11 display opens;
  fixed in 0.37.2) and `field-offset` 0.3.6. Not looked into. It needs a
  dependency bump or an accepted entry in `.cargo/audit.toml`.
- Carried over, unchanged:
  - A login that already sits in a successor settings block is invisible, and
    the next settings write still drops it (#1012). Only a build made between
    #1020 and #1025 could list such a block.
  - Recognition stops at 16 settings uuids. The trash lists still show a
    trashed settings block (#945), and the bridge still finds the settings
    block by name (#947).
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
  - `spec_test_name_freshness.py` is not a gate (#642 / #607). It reports the
    same 103 citations on `main` and here.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary/.worktrees/mut1008
pwd && git branch --show-current     # fix/1008-keep-local-outlasts-tombstone
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/1008-keep-local-outlasts-tombstone --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib --test sync_keep_local --test sync_merge_write
```

The leftover copy in the main checkout. The first command compares it with
`af0ccb7c`; the only expected difference is that
`core/src/sync/commit/apply/tests.rs` shows as deleted, because it is untracked
there. The second should print nothing. Then discard the copy:

```bash
cd /Users/hherb/src/secretary && git branch --show-current   # fix/1008-keep-local-resurrects
git diff --stat af0ccb7c
diff core/src/sync/commit/apply/tests.rs <(git show af0ccb7c:core/src/sync/commit/apply/tests.rs)
git restore . && rm -r core/src/sync/commit/apply
```

Once merged: `git switch main && git pull`, remove the worktree
(`git worktree remove .worktrees/mut1008`), delete both `fix/1008-*` branches,
comment on #1008, then start item 2 (#1010).

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
