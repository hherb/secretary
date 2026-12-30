# NEXT_SESSION.md: no prompt for a deletion that has already lost (#763)

Branch `fix/763-no-veto-on-live-merge`, in the worktree `.worktrees/mut1008`,
base `498603ac` (`main`, the #1027 merge).

## (0) State at session start

PR #1027 (#1008) had merged as `498603ac`. You ruled on #763: the keep-or-delete
prompt should not appear when a newer edit has already beaten the deletion.

The main checkout still holds the leftover copy of the #1008 work, on
`fix/1008-keep-local-resurrects`. Section 4 has the check and the cleanup.

## (1) What shipped

- `prepare_merge` raises a veto only when the merge does not leave the record
  live. A record the adopted copy does not hold at all still raises one.
- `keep_local` loses the branches #1027 added for a live merged record, since
  no veto leads there. One guard stays: a live merged record is never
  overwritten (a `record_uuid` in two diverging blocks can still get there,
  #833). The three unit tests of those branches went with them.
- The user guide says that a record changed after its deletion stays without a
  question.
- Filed: #1028 (section 2, item 3).

The gates and the mutation results are in the PR description.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. #763 and #1008 are
   then closed in code and yours to close.
2. **#1010, #1014, #1024** are implementable as written; acceptance is in each
   issue. (#1010 adds the emptied-tombstone warning on iOS, macOS and Android;
   #1014 splits `test_smoke.py`; #1024: `block_summaries()` is documented as
   sorted but lists a block added in the session last.) **#1026** is small.
   Acceptance: a tombstone whose `last_mod_ms` is after the local edit is
   offered as a veto whatever its `tombstoned_at_ms` says, and a kept record
   survives the next merge with it.
3. **#1028: an edit that beats a deletion keeps only the edited fields.** Needs
   your ruling (options in the issue; 2 or 3 recommended). This is data loss
   in an ordinary two-device merge, so it ranks above the rest.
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

- **No prompt means no way to put the dropped fields back.** In a merge of
  three or more concurrent copies where a newer edit beat the deletion, "keep"
  used to restore the fields the staleness filter dropped (#1027). Now nothing
  asks, and only the edited fields stay, as in any two-copy merge (#1028).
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
pwd && git branch --show-current     # fix/763-no-veto-on-live-merge
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/763-no-veto-on-live-merge --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib --test sync_keep_local --test sync_merge_vetoes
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
(`git worktree remove .worktrees/mut1008`), and delete the two `fix/1008-*`
branches and this one.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
