# NEXT_SESSION.md: the sync veto reads the death clock the merge reads (#1026)

Branch `fix/1026-veto-reads-merge-death-clock`, in the worktree
`.worktrees/fix1026`, base `2995b79e` (`main`, the #1038 merge).

## (0) State at session start

PR #1038 (#1012) had merged as `2995b79e`. Its worktree
(`.worktrees/fix1012`) and branch were still there and are now removed. No PR
was open. Items 2 and 3 of the last handoff (#754, #1039) need your ruling,
so this session did item 4.

## (1) What shipped

- `9394d37c` **(#1026)**: the sync veto and the merge now read one death
  clock off a tombstone. A tombstone is supposed to have `last_mod_ms` equal
  to `tombstoned_at_ms` (crypto-design §11.5), but record decode does not
  check it. The merge reads `last_mod_ms`; the veto read `tombstoned_at_ms`.
  `tombstone_veto_set` (`core/src/sync/prepare/veto.rs`) now calls the
  merge's own `clamp_death_clock`, for the comparison and for the clock the
  veto carries.
- **The bug was real.** The issue had it by reading only. A new test
  reproduced it through `prepare_merge`: a tombstone with `tombstoned_at_ms`
  before the local edit and `last_mod_ms` after it deleted the record, and no
  veto was offered.
- **Not the fix the issue suggested.** It proposed `death_clock_of`, which
  takes the larger of the two values. That would still offer a veto for a
  tombstone the merge has decided against (the issue's case 2), so the veto
  uses the merge's function instead.
- Tests, all red before the fix: three unit tests in
  `core/src/sync/prepare/tests.rs` (veto raised when `tombstoned_at_ms`
  trails; none when the merge reads the tombstone as older; in a fold, the
  veto names the tombstone that won), and
  `a_tombstone_with_a_trailing_tombstoned_at_is_vetoed_and_a_keep_outlasts_it`
  in `core/tests/sync_merge_vetoes.rs` (veto raised, kept, then merged
  against the tombstone in both orders).
- ROADMAP has the entry; CLAUDE.md has one sentence with the rule. README is
  unchanged: no shipped app can write such a record.
- No spec, wire or FFI change. Nothing changes for a well-formed tombstone.
- **`/finalcheck` review (three agents: code, tests, comments), then fixes.**
  No defect in the fix. What changed:
  - `bfcd44dc`: `clamp_death_clock`'s doc no longer says the veto asks about
    "exactly" the tombstones the merge lets win (false on a tie and in an
    adopting fold). The veto doc now says what an adopting fold reads.
  - `7e1b3769`: three more unit tests (the latest of several tombstones and a
    tie between them are both decided on the clock the merge reads; a live
    peer that was once deleted raises no veto). The integration test now
    commits at 60, between the tombstone's two clocks, and asserts the kept
    record's clocks. Before, it committed at 1,000,000 and its last loop
    could not fail on the death clock.
  - `14fe5483`: test comments in three more files that still said the veto
    fires on `tombstoned_at_ms`.
- **Mutation harness, run after those fixes** (`scripts/mutate.py`, exit 0,
  tree clean afterwards). Gate for V1 to V4:
  `cargo test --release --locked -p secretary-core --lib sync::prepare`;
  for V5: `... --test sync_merge_vetoes`.

  | # | Mutation | Outcome | Reds |
  |---|---|---|---|
  | V1 | comparison clamped, carried value raw | RED_AS_EXPECTED | `a_tombstone_whose_tombstoned_at_trails_its_last_mod_still_vetoes`, `the_latest_tombstone_is_chosen_by_the_clock_the_merge_reads`, `a_tie_is_on_the_clock_the_merge_reads` |
  | V2 | carried value clamped, comparison raw | RED_AS_EXPECTED | `a_tombstone_whose_tombstoned_at_trails_its_last_mod_still_vetoes`, `a_tombstone_the_merge_reads_as_older_than_the_local_edit_raises_no_veto` |
  | V3 | `death_clock_of` (the issue's suggestion) in place of the clamp | RED_AS_EXPECTED | `a_tombstone_the_merge_reads_as_older_than_the_local_edit_raises_no_veto`, `the_veto_names_the_tombstone_the_merge_let_win` |
  | V4 | live-peer guard removed | RED_AS_EXPECTED | `a_live_peer_that_was_once_deleted_raises_no_veto` |
  | V5 | `resurrect` writes at the raw `now_ms` | RED_AS_EXPECTED | `a_tombstone_with_a_trailing_tombstoned_at_is_vetoed_and_a_keep_outlasts_it` |

  All five were live by the artifact proof. The other tests each row may
  also red were not listed in the spec, so they are not in the table.
- **Filed from the review**, all by reading only: #1043 (an adopting fold
  takes a deletion with no prompt when the tombstone's clock is at or before
  the local edit), #1044 (a restore keeps a foreign tombstone's raw
  `tombstoned_at_ms`), and comments on #1030 (two copies are enough when the
  deleting device also restored the record) and #1009 (such a record empties
  the other copy too).

Gates run on the worktree after the review fixes, each judged by its exit
code: `cargo fmt --all -- --check`,
`cargo clippy --release --locked --workspace --tests -- -D warnings` (and
the same for `secretary-core` with `--features differential-replay`), both
`cargo doc` forms with `RUSTDOCFLAGS="-D warnings"`,
`cargo build --release --locked --workspace`,
`cargo test --release --locked --workspace` and the `differential_replay`
test. All passed. The two hygiene guards passed before the review fixes,
which touched only comments and tests in `core/` and `cli/tests/`.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. #1026 is then
   yours to close. #1012, #753 and #1030 are also still open.
2. **#754: crash residue plus an unusable or stale record has no way out in
   any app.** Needs your ruling.
3. **#1039: a failed settings read silently sets the trash retention window to
   90 days, and the permanent purge uses it.** All clients. On desktop a
   warning is enough to start with; whether a purge should be refused while the
   window is a fallback needs your ruling.
4. **#1010, #1014, #1024** are implementable as written; acceptance is in each
   issue. (#1010 adds the emptied-tombstone warning on iOS, macOS and Android;
   #1014 splits `test_smoke.py`; #1024: `block_summaries()` is documented as
   sorted but lists a block added in the session last.)
5. **#798: the dependency audit** (section 3).
6. **Manual GUI pass** (needs you at the devices; use a throwaway vault).
   Nothing new from this PR: no app can write the tombstone it is about.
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
7. **#1043** needs a ruling: whether an adopting fold should ask about a
   deletion whatever the wall clocks say. **#1044** is implementable as
   written (one line in `resurrect`, plus a test).
   **#1007, #1011** need a ruling. #1007 asks whether §11.3 should tell writers
   how to clock a resurrection; the merge does one too since #1028. **#1021**
   needs one decision first: what a purged entry becomes when its block is
   trashed. **#1023** needs a small UI choice (check the name in the dialog,
   or close it). **#1037** needs one: move the login out, show the block, or
   accept it. **#1041** (an older client's settings write deletes a setting a
   newer one added) needs one: how a setting is removed on purpose. Settle it
   before a fifth setting ships.
8. **#1033** (the reset does not look at the record again, so after a temporary
   read failure it can replace a good one; needs a new FFI argument), **#1034**
   (the browser host opens without the rollback check; has to be settled before
   D.4.4), **#1035** (Python has no reset), **#1040** (two threads editing one
   block through one handle can lose an edit; no app can reach it), and the
   rest of **#756**.
9. **The rest of `loop:needs-human`.** The ones that are spec rulings:
   #833, #797, #668, #693, #580, #1000, #1036.

## (3) Open decisions and risks

- **One behaviour change the first pass did not state (#1043).** In an
  adopting fold the merge reads no record clock: it takes the dominating
  copy whole. A foreign tombstone with `last_mod_ms` before the local edit
  and `tombstoned_at_ms` after it used to raise a veto there and no longer
  does. A well-formed tombstone from a device whose clock runs behind has
  always been taken that way, with no prompt.
- **The review agents read the code; they ran nothing.** What was run is the
  gate list and the mutation table in section 1.
- **Record decode still accepts a tombstone whose two clocks disagree.**
  That is unchanged and is the reason this fix was needed. Rejecting it at
  decode would narrow a frozen decoder, and was not considered here.
- **The veto shows `last_mod_ms` as the deletion time** for such a tombstone.
  For a well-formed one the two values are the same, so no app changes.
- Carried over, unchanged:
  - **An older build still drops the login.** On a vault shared with a device
    that does not have #1012, that device reads a settings block with two
    live records as the default settings (with a warning), and its next
    settings write drops the login.
  - **`LiveRecordOmitted` is stricter for foreign callers**: code that used
    `save_block` to remove records now has to call `tombstone_record`. That
    is the ruling; no shipped app did it. The error's message is agent
    wording.
  - **A damaged sync record blocks biometric and recovery-phrase opens** until
    one password open resets it. You accepted this cost. Someone who knows
    only the recovery phrase has no way in on that device until the record is
    removed by hand.
  - **A vault that also needs crash repair is stuck** in every app: the open
    asks for repair, repair refuses on the damaged record, and the reset stops
    at the crash residue. It fails closed and loses nothing. Noted on #754.
  - **A sync-state folder the app cannot read or write keeps the vault shut**:
    the open refuses, and the reset fails until the folder is fixed. It can
    happen on a computer if `secretary-sync` once ran as root. The message and
    the user guide say what to check.
  - **#753's wording is agent wording too**: the dialog title and text, the
    biometric and recovery-phrase message, the hint on the two sync messages,
    and desktop's "Couldn't save this device's sync record".
  - **No app was driven end to end with a damaged record.** The Android
    dialog's first 4 Compose tests passed on an emulator (the 5th, for the
    damaged-record text, was only compiled); the iOS and macOS screens were
    built and their logic tested on the host, not run.
  - **The dependency audit fails on `main`** on two denied warnings: `tao`
    0.35.3 (RUSTSEC-2026-0717, a null dereference when no X11 display opens;
    fixed in 0.37.2) and `field-offset` 0.3.6. Not looked into. It needs a
    dependency bump or an accepted entry in `.cargo/audit.toml`.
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
cd /Users/hherb/src/secretary/.worktrees/fix1026
pwd && git branch --show-current     # fix/1026-veto-reads-merge-death-clock
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/1026-veto-reads-merge-death-clock --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib sync::prepare::tests && \
  cargo test --release -p secretary-core --test sync_merge_vetoes
```

`ios/scripts/build-xcframework.sh` fails at `lipo` when `CARGO_TARGET_DIR` is
set: it reads the checkout's own `target/`. Android needs
`ANDROID_HOME=$HOME/Library/Android/sdk`.

Once merged: `git switch main && git pull` in the main checkout, remove the
worktree (`git worktree remove .worktrees/fix1026`) and delete this branch.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
