# NEXT_SESSION.md: a damaged sync record stops the unlock (#753)

Branch `fix/753-refuse-open-on-unreadable-baseline`, in the worktree
`.worktrees/fix753`, base `b0ab8ab4` (`main`, the #1031 merge).

## (0) State at session start

PR #1031 (#1028) had merged as `b0ab8ab4`. You ruled on three issues:

- **#753:** refuse the open and offer the reset.
- **#1012:** refuse a whole-block save that leaves out a live record.
- **#1030:** accept it and document it.

Cleaned up as the last handoff asked: the worktree `.worktrees/mut1008` and the
four local branches for #1028, #763 and #1008 are gone. Each was at, or an
ancestor of, its merged PR's head. Their remote branches were not touched.

## (1) What shipped

- `157fad4b` **(#753)**: opening a vault now stops when this device's record of
  the newest version seen cannot be used: damaged, unreadable, or for another
  vault. Before, the check for an old copy was skipped with no message. An
  absent record still means a first open.
- On desktop, iOS, macOS and Android, a password unlock then offers the
  existing "Reset and open", with its own text. A biometric (Touch ID on the
  macOS app included) or recovery-phrase unlock points at the master password.
- The sync messages for the same two errors now say how to reset the record.
- No new FFI error, and no spec or wire change.
- The commit after it **(#1030)**: the accepted limit is stated in the user
  guide, in `whole_record.rs` and in ROADMAP. No behaviour change.

- **The review round on #1032** added:
  - a test that all three public opens run the check (before, only the password
    one was pinned), and a reset test for each kind of damage;
  - the state file is flushed to disk before it replaces the old one, so a
    power cut cannot itself damage it;
  - `secretary-sync` takes its lock before it reads the state file, so it
    cannot put an older record back over a newer one;
  - the reason for the refusal reaches the iOS, macOS and Android logs;
  - desktop has its own message for a reset that cannot save the record, and
    the user guide says which folder to check.

The gates and the mutation results are in the PR description.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. #753 and #1030
   are then yours to close.
2. **#1012, now ruled: refuse the save.** Acceptance: a whole-block
   `save_block` update that leaves out a live record gets a typed error and
   writes nothing; leaving out a tombstoned record still works (#768);
   Swift, Kotlin and Python map the error. Watch `write_settings`, the only
   production caller: it sends one record, so a settings block that holds
   another live one (a login moved into it, section 3) would make settings
   impossible to save. It has to send that record along. A new `FfiVaultError`
   variant also needs both `ConformanceErrors` harnesses.
3. **#754: crash residue plus an unusable or stale record has no way out in
   any app.** Needs your ruling. This PR makes it reachable with a damaged
   record too (section 3).
4. **#1026** is small. Acceptance: a tombstone whose `last_mod_ms` is after the
   local edit is offered as a veto whatever its `tombstoned_at_ms` says, and a
   kept record survives the next merge with it. The place is
   `core/src/sync/prepare/veto.rs`.
5. **#1010, #1014, #1024** are implementable as written; acceptance is in each
   issue. (#1010 adds the emptied-tombstone warning on iOS, macOS and Android;
   #1014 splits `test_smoke.py`; #1024: `block_summaries()` is documented as
   sorted but lists a block added in the session last.)
6. **#798: the dependency audit** (section 3).
7. **Manual GUI pass** (needs you at the devices; use a throwaway vault):
   - Overwrite `<vault uuid>.state.cbor` in the app's sync-state folder with
     any text, then unlock with the password. The dialog says the sync record
     is damaged; Cancel leaves the vault locked; "Reset and open" opens it, and
     the next unlock asks nothing. With biometrics, the message points at the
     master password. (#753, new.)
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
   or close it).
9. **Filed from the review of this PR:** **#1033** (the reset does not look at
   the record again, so after a temporary read failure it can replace a good
   one; needs a new FFI argument), **#1034** (the browser host opens without the
   rollback check; has to be settled before D.4.4), **#1035** (Python has no
   reset). One of the three gaps in
   **#756** is closed: iOS `DeviceUnlockOpen` is tested.
10. **The rest of `loop:needs-human`.** The ones that are spec rulings:
    #833, #797, #668, #693, #580, #1000, and the new **#1036** (one sentence in
    crypto-design §10 is not true for an unusable record).

## (3) Open decisions and risks

- **A damaged record now blocks biometric and recovery-phrase opens** until one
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
- **The new wording is agent wording**: the dialog title and text, the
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
cd /Users/hherb/src/secretary/.worktrees/fix753
pwd && git branch --show-current     # fix/753-refuse-open-on-unreadable-baseline
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/753-refuse-open-on-unreadable-baseline --json number -q '.[0].number')"
cargo test --release -p secretary-ffi-bridge --lib vault::
```

`ios/scripts/build-xcframework.sh` fails at `lipo` when `CARGO_TARGET_DIR` is
set: it reads the checkout's own `target/`. Android needs
`ANDROID_HOME=$HOME/Library/Android/sdk`.

Once merged: `git switch main && git pull` in the main checkout, remove the
worktree (`git worktree remove .worktrees/fix753`) and delete this branch.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
