# NEXT_SESSION.md: a whole-block save cannot drop a live record (#1012)

Branch `fix/1012-refuse-omitted-live-record`, in the worktree
`.worktrees/fix1012`, base `1d8aaba1` (`main`, the #1032 merge).

## (0) State at session start

PR #1032 (#753, #1030) had merged as `1d8aaba1`, and its worktree and branch
were already gone. No PR was open. This session did item 2 of the last
handoff, which you had ruled on: refuse the save.

## (1) What shipped

- `835a0cb1` **(#1012)**: a whole-block `save_block` over an existing block
  that leaves out a live record is refused with a new error,
  `LiveRecordOmitted`, which names the first record left out. Nothing is
  written. Leaving out a deleted (tombstoned) record still works (#768).
- Swift, Kotlin and Python map the error (Python: `VaultLiveRecordOmitted`).
  A new vector, `save_block_omits_live_record`, checks it in Rust, Swift and
  Kotlin.
- **The settings write no longer goes through `save_block`.** It replaces its
  own record and leaves every other record in the block as it is, time stamps
  included. Sending them along, as the last handoff suggested, would have given
  them a new time stamp, and that can undo another device's deletion.
- **Settings are found by their record id.** The read used to answer the
  default settings for any settings block holding more than one live record, so
  keeping the login alone would have reset the settings for good.
- The commit after the handoff adds a test that a settings write gives a new
  time stamp only to the setting it changes (#766). The mutation run showed that
  nothing checked it once the write left `save_block`.
- Five comments that said a record in the settings block is lost at the next
  settings write are corrected (bridge, uniffi, Python, iOS, Android).
- **The review found no fault in the code**, but the settings write had lost
  tests it used to get from `save_block`. Added: it keeps other records'
  deletions, unknown data and versions; it refuses a block it cannot read; it
  is stamped after a deletion made by a device whose clock is ahead; and the
  read takes a block's only record, but not the first of several. Docs the
  change had made wrong are corrected.
- No spec or wire change.

Filed: **#1037** (the kept login is shown by no app), and three older gaps the
review found: **#1039**, **#1040**, **#1041**. Updated: **#947**.
The gates and the mutation results are in the PR description.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. #1012 is then
   yours to close. #753 and #1030, from the last PR, are also still open.
2. **#754: crash residue plus an unusable or stale record has no way out in
   any app.** Needs your ruling.
3. **#1039: a failed settings read silently sets the trash retention window to
   90 days, and the permanent purge uses it.** All clients. On desktop a
   warning is enough to start with; whether a purge should be refused while the
   window is a fallback needs your ruling.
4. **#1026** is small. Acceptance: a tombstone whose `last_mod_ms` is after the
   local edit is offered as a veto whatever its `tombstoned_at_ms` says, and a
   kept record survives the next merge with it. The place is
   `core/src/sync/prepare/veto.rs`.
5. **#1010, #1014, #1024** are implementable as written; acceptance is in each
   issue. (#1010 adds the emptied-tombstone warning on iOS, macOS and Android;
   #1014 splits `test_smoke.py`; #1024: `block_summaries()` is documented as
   sorted but lists a block added in the session last.)
6. **#798: the dependency audit** (section 3).
7. **Manual GUI pass** (needs you at the devices; use a throwaway vault).
   Nothing new from this PR: no app can reach the new error.
   - Overwrite `<vault uuid>.state.cbor` in the app's sync-state folder with
     any text, then unlock with the password. The dialog says the sync record
     is damaged; Cancel leaves the vault locked; "Reset and open" opens it, and
     the next unlock asks nothing. With biometrics, the message points at the
     master password. (#753.)
   - Two devices, both offline: delete a login on B, then change only its
     password on A. Sync both. The login is there on both, with its user name
     and the new password, and nothing asked. (#1028.)
   - Two devices: edit a record on A, delete it on B, sync, and choose "keep"
     on the device that asks. Change another record of that block on B before
     it syncs, then sync both. The record is still there on both. (#1008.)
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
8. **#1007, #1011** need a ruling. #1007 asks whether §11.3 should tell writers
   how to clock a resurrection; the merge does one too since #1028. **#1021**
   needs one decision first: what a purged entry becomes when its block is
   trashed. **#1023** needs a small UI choice (check the name in the dialog,
   or close it). **#1037** needs one: move the login out, show the block, or
   accept it. **#1041** (an older client's settings write deletes a setting a
   newer one added) needs one: how a setting is removed on purpose. Settle it
   before a fifth setting ships.
9. **#1033** (the reset does not look at the record again, so after a temporary
   read failure it can replace a good one; needs a new FFI argument), **#1034**
   (the browser host opens without the rollback check; has to be settled before
   D.4.4), **#1035** (Python has no reset), **#1040** (two threads editing one
   block through one handle can lose an edit; no app can reach it), and the
   rest of **#756**.
10. **The rest of `loop:needs-human`.** The ones that are spec rulings:
    #833, #797, #668, #693, #580, #1000, #1036.

## (3) Open decisions and risks

- **An older build still drops the login.** On a vault shared with a device
  that does not have this change, that device reads a settings block with two
  live records as the default settings (with a warning), and its next settings
  write drops the login.
- **The new error is stricter for foreign callers**: code that used
  `save_block` to remove records now has to call `tombstone_record`. That is
  the ruling; no shipped app did it.
- **The error's message is agent wording.**
- **A damaged sync record blocks biometric and recovery-phrase opens** until one
  password open resets it. You accepted this cost. Someone who knows only the
  recovery phrase has no way in on that device until the record is removed by
  hand.
- **A vault that also needs crash repair is stuck** in every app: the open asks
  for repair, repair refuses on the damaged record, and the reset stops at the
  crash residue. It fails closed and loses nothing. Noted on #754.
- **A sync-state folder the app cannot read or write keeps the vault shut**:
  the open refuses, and the reset fails until the folder is fixed. It can happen
  on a computer if `secretary-sync` once ran as root. The message and the user
  guide say what to check.
- **#753's wording is agent wording too**: the dialog title and text, the
  biometric and recovery-phrase message, the hint on the two sync messages, and
  desktop's "Couldn't save this device's sync record".
- **No app was driven end to end with a damaged record.** The Android dialog's
  first 4 Compose tests passed on an emulator (the 5th, for the damaged-record
  text, was only compiled); the iOS and macOS screens were built
  and their logic tested on the host, not run.
- **The dependency audit fails on `main`** on two denied warnings: `tao`
  0.35.3 (RUSTSEC-2026-0717, a null dereference when no X11 display opens;
  fixed in 0.37.2) and `field-offset` 0.3.6. Not looked into. It needs a
  dependency bump or an accepted entry in `.cargo/audit.toml`.
- Carried over, unchanged:
  - A device without #1028 that does the merge writes the reduced record, and
    the others adopt it.
  - A keep still beats a third device's older, unsynced edit. §11.3 prescribes
    this, and a restore has the same cost (#769).
  - Records kept by a build before #1027 still carry the old clock and can
    still be deleted again, until they are edited or kept once more.
  - Recognition stops at 16 settings uuids. The trash lists still show a
    trashed settings block (#945), and the bridge still finds the settings
    block by name (#947).
  - Refusing an insert over a trashed uuid (rather than clearing the trash
    entry) was a recommendation, not your ruling. §11.6 supports it.
  - The successor-uuid scheme has to stay as it is once released. It is
    documented in the bridge only.
  - A peer on an older build can still write a uuid into both lists, or a
    repeated record uuid. Nothing on the read side rejects either.
  - Edit and delete still stamp the raw wall clock (#1011, #1007).
  - Records restored by a build before #769 still hold dead fields (#1009). A
    merge of two concurrent copies repairs them; nothing else does.
  - Both Android banner sentences from #1017 are agent wording.
  - #666 is "mostly fixed" (`c98e932d`); the residue is
    `UnknownValue::from_canonical_cbor` not running the walk.
  - Two stale detached worktrees under `.claude/worktrees/`, not touched.
  - `crypto/kem.rs` is 518 lines, the only `core/src` file past 500.
    `sync/prepare.rs` is at 500 exactly: split before adding to it.
  - `spec_test_name_freshness.py` is not a gate (#642 / #607).

## (4) How to resume

```bash
cd /Users/hherb/src/secretary/.worktrees/fix1012
pwd && git branch --show-current     # fix/1012-refuse-omitted-live-record
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/1012-refuse-omitted-live-record --json number -q '.[0].number')"
cargo test --release -p secretary-ffi-bridge --lib save:: && \
  cargo test --release -p secretary-ffi-bridge --test settings --test settings_beside_a_login
```

`ios/scripts/build-xcframework.sh` fails at `lipo` when `CARGO_TARGET_DIR` is
set: it reads the checkout's own `target/`. Android needs
`ANDROID_HOME=$HOME/Library/Android/sdk`.

Once merged: `git switch main && git pull` in the main checkout, remove the
worktree (`git worktree remove .worktrees/fix1012`) and delete this branch.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
