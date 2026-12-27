# NEXT_SESSION.md: an insert under a uuid that is taken is refused (#771, #1016)

Branch `fix/771-1016-refuse-colliding-uuids`, in the main checkout (no
worktree), base `6aa15c02` (`main`, the #1015 merge).

## (0) State at session start

The previous baton
(`2026-12-25-save-block-rejects-repeated-record-uuid-shipped.md`) was
current: PR #1015 (#770) had merged as `6aa15c02`, and `main` was clean.

Its item 1 is done: #770 carries a "closed in code" comment. This session is
its item 2.

Tracker now: 116 open issues.

| Label | Count |
|---|---|
| `loop:ready` | 2 (#1017, #1018) |
| `loop:blocked` | 11 |
| `loop:needs-human` | 89 (#771 and #1016 among them until closed) |
| `loop:epic` | 6 |
| no `loop:*` label | 8 (#1007-#1011, #1014, #1019, #1021) |

## (1) What shipped

| SHA | What |
|---|---|
| `f3d54443` | #771 and #1016. ROADMAP and README entries. |
| the commits after it | This handoff, and `random_nonce` in place of a zeroed nonce buffer in `crash_recovery.rs`: moving that buffer raised a CodeQL alert (#364 in code scanning). |

**#771.** Saving a new block under a uuid that was only in `manifest.trash`
wrote a signed manifest with the uuid in both `blocks` and `trash`.
crypto-design §11.6 already requires the two to be disjoint, so this is
conformance and **no spec edit was needed**. Core's `save_block` now returns
`VaultError::BlockUuidInTrash` before any write, for a trashed or a purged
entry. Updating a live block is never refused, so a vault that already holds
a uuid in both lists stays editable.

**#1016.** `append_record` and `move_record` pushed a second record under a
`record_uuid` the target block already held, live or tombstoned. Both now
call `edit/uuid_collision.rs::ensure_record_uuid_unused` after decrypting the
target and before any write. The check is in the bridge, not in core, so a
block that already holds a repeat stays editable.

**Two new `FfiVaultError` variants**, `BlockUuidInTrash` and
`RecordUuidAlreadyInBlock`, each with a `uuid_hex`. Projected through uniffi
(UDL) and pyo3 (`VaultBlockUuidInTrash`, `VaultRecordUuidAlreadyInBlock`).
Desktop's insert commands report both as `RecordSaveFailed`; its generic
`map_ffi_error` maps them to `Internal`. iOS and Android are unchanged: their
default arms take both, because the apps mint a fresh uuid per insert.

**`write_settings` had to change too.** It is the one caller with a fixed
block uuid, so after that block was trashed every settings write would have
been refused. Now:

- trashed: it restores the block, then saves over it. The uuid stays the one
  the clients hide.
- purged, or trashed but not restorable (trash file missing or damaged, or a
  recipient's card gone): it uses
  `deterministic_uuid_16("__secretary_app_settings__/<n>")`, `n` being the
  number of settings uuids that could not be reused. The name scheme is
  format-frozen from this release on. The clients list such a block (#1019).

Tests (the core and bridge refusal tests failed first with `got Ok(())`; the
uniffi and pytest ones were written after the variants existed):

- `core/tests/save_over_trashed.rs` (new, 4), bridge
  `edit::uuid_collision::tests` (5), bridge `trash_block.rs` (1) and
  `settings.rs` (3, the first with 0, 1 and 2 purges), uniffi `block_crud.rs` (2),
  pytest `test_block_crud.py` (2).
- Seven fixtures built "live and trashed" by saving over trash, which is the
  bug. They now use `restore_block`, or put the entry back and re-sign the
  manifest (`crash_recovery.rs::sweep_skips_live_uuid`, `purge.rs`). The
  first is stronger than before: its live file matches the trash entry's
  fingerprint, so only the live gate protects it.

**Gates** (by exit code, all 0, on the tree of the first commit; the PR
review's changes are under "PR review" below):

- Every workspace test binary plus doctests: 2567 passed, 0 failed, 27
  ignored (2554 on `main`). Run by a session script that builds once and runs
  the binaries three at a time, not by a plain `cargo test --workspace`.
- `cargo build --release --locked --workspace`;
  `cargo clippy --release --locked --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates.
- `check-error-payload-hygiene.py`, `check-secret-slot-hygiene.sh`,
  `check-test-support-placement.py`, `check-lean-binding.sh`,
  `check-ci-wiring.py`, each with `--self-test` first.
- The ffi-py pytest suite: 144 passed (142 on `main`).
- The Swift and Kotlin conformance runners (38/38 each) and both smoke
  runners.
- Android: `:vault-access:test testDebugUnitTest :app:assembleDebug`.
- Not run: `conformance.py` and the differential replay (no spec or wire
  change), a SecretaryKit or iOS app build (its mapping has a default arm;
  CI's macOS jobs cover it), and no on-device pass.

**Mutations** (`scripts/mutate.py`, `--self-test` 22/22 first; exit 0, tree
restored). All seven `RED_AS_EXPECTED`, live by artifact:

| Mutation | Gate | Reds |
|---|---|---|
| core: no trash check on insert | `cargo test -p secretary-core --test save_over_trashed` | `save_over_a_trashed_uuid_is_refused_and_writes_nothing` |
| core: purged entries exempt | same | `save_over_a_purged_uuid_is_refused_and_writes_nothing` |
| bridge: append does not check | `cargo test -p secretary-ffi-bridge --lib uuid_collision` | `append_over_a_live_record_uuid_is_refused` |
| bridge: move does not check | same | `move_onto_a_live_record_uuid_is_refused_and_keeps_the_source` |
| bridge: tombstoned records exempt | same | `append_over_a_tombstoned_record_uuid_is_refused`, `move_back_onto_the_tombstone_left_behind_is_refused` |
| settings: trashed block skipped, not restored | `cargo test -p secretary-ffi-bridge --test settings` | `write_after_the_settings_block_was_trashed_reuses_or_succeeds_it` |
| settings: purged block not skipped | same | same |

**Review.** One review agent read the diff before the commit. It found no
defect in the two refusals and three in the first `write_settings` version,
which minted a random uuid: two devices would have made two settings blocks,
and restoring the old block would have brought old settings back. The version
above fixes both. It also corrected two ROADMAP sentences.

**PR review** (four review agents on PR #1020; fixed in the commit after
`74afaaac`). One regression in this branch, the rest tests and wording:

- `write_settings` failed for good when the trashed settings block could not
  be restored, where `main` had saved over it. It now moves on to the
  successor uuid for `BlockPurged`, `BlockNotInTrash`, `CorruptVault` and
  `MissingRecipientCard`, and still reports every other error.
- Five test gaps: the collision tests used one-entry lists, so a check of the
  last entry alone passed; the restore-over-live test no longer built the
  state its gate protects; the settings test had no unrelated purged block;
  the successor uuids were pinned by a copy of the code, now by literals.
- `scripts/mutate.py`: seven new mutations (last trash entry only; last record
  only; restore's live check skipped when a trash entry exists; each of three
  settings error arms removed; settings skipping on any error), all
  `RED_AS_EXPECTED`. The last was green first, against a stale-session test
  that `save_block` satisfied by itself, so an I/O test replaced it.
- `move_record`'s docs now say what the refusal means on a retry, and
  `create_block`'s that a live collision empties the block.
- Gates re-run on the fixed tree, all exit 0: `cargo test --release --locked
  --workspace` (2569 passed, 0 failed, 27 ignored), release build, clippy,
  fmt, both rustdoc gates, four hygiene and wiring guards, both conformance
  runners, `swift test` for `SecretaryVaultAccess`. pytest, the Android build
  and the smoke runners were not re-run (only comments changed there).

**Filed:** #1019 (a successor settings block shows in the block lists), and
from the PR review #1021 (a block already in both lists cannot be trashed;
measured, predates this branch). Comments added to #1018 and #1019.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #771 and #1016.
2. **#1017 and #1018** are `loop:ready`: the Android banner that says
   "Couldn't read the vault" for a refused write, and the stale payload-guard
   census figures (this PR adds two gated fields, so re-measure). Acceptance
   is in each issue.
3. **#1012: an omitted live record is removed with no tombstone.** Needs
   your ruling first. If the ruling is "tombstone it", the change sits in
   `BlockInput::into_block_plaintext`. Acceptance for that ruling: an
   update that omits a live record leaves it tombstoned at the write
   clock, and a merge against a peer's live copy keeps it deleted.
4. **#753: the open-time §10 check skips a corrupt or mismatched
   sync-state file silently.** Needs your ruling on the fail direction (the
   repair path already fails closed, #384). Security-relevant: rollback
   detection is off at open while the file stays bad. **#754** is its
   neighbour: with crash residue plus a stale sync baseline, open says
   repair, repair says corrupt and reset says repair.
5. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
   - Delete a record, restore it, sync against a second device. The fields
     are still there on both. (#769.)
6. **#1007-#1011** (from the PR #1006 review). #1007 and #1011 need a ruling;
   #1008 and #1010 are implementable as written. **#1014** (split
   `test_smoke.py`) and **#1019** are implementable too. **#1021** needs one
   decision first: what a purged entry becomes when its block is trashed.
7. **The rest of `loop:needs-human`.** The ones that are spec rulings:
   #833, #797, #668, #693, #580, #1000. `gh issue list --label
   loop:needs-human` has the full list; each carries a one-line triage
   comment saying what it waits on.

## (3) Open decisions and risks

- **Refusing (rather than, say, clearing the trash entry) was the previous
  baton's recommendation, not your ruling.** §11.6 supports it. Yours to
  overrule at review.
- **The successor-uuid scheme for a purged settings block is new and has to
  stay as it is** once released, or two versions would make two settings
  blocks. It is documented in the bridge only.
- **The merge consequence was reasoned, not run.** That a re-inserted block
  could be trashed again by a later conflict-copy merge follows from
  §11.6's covered-version rule; no test demonstrates it on the old code.
- **A peer on an older build can still write both faults.** Nothing on the
  read side rejects a uuid in both lists, or a repeated record uuid.
- A settings write that restores the block does two manifest writes. A crash
  between them leaves the old settings live, and the next write works.
- If a settings block that could not be restored is restored later (its trash
  file synced in late), two live blocks carry the settings name. The by-name
  lookup takes the first in manifest order, the same one on every device once
  the manifest is reloaded.
- **#1019 can lose a secret:** a login moved into a listed settings block is
  dropped by the next settings write. Worth doing before the next release.
- Carried over: the bridge's `save_block` does not check for repeats inside
  one `BlockInput` (the binding wrappers do, #770); a restore or edit can
  carry a clock ahead of this device's wall clock; edit and delete still
  stamp the raw wall clock (#1011, #1007); records restored by a build before
  #769 still hold dead fields (#1009).
- #666 is "mostly fixed" (`c98e932d`); the residue is
  `UnknownValue::from_canonical_cbor` not running the walk. Close or split.
- Stale worktrees not touched: two detached ones under
  `.claude/worktrees/`.
- `crypto/kem.rs` is 518 lines, the only `core/src` file past 500.
- Carried over: CodeQL alerts from file moves may re-report at new paths;
  `spec_test_name_freshness.py` is not a gate (#642 / #607), and reports the
  same 103 on `main` and here.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/771-1016-refuse-colliding-uuids, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/771-1016-refuse-colliding-uuids --json number -q '.[0].number')"
cargo test --release -p secretary-core --test save_over_trashed
cargo test --release -p secretary-ffi-bridge --lib uuid_collision
cargo test --release -p secretary-ffi-bridge --test settings
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#771 and #1016, then start item 2.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
