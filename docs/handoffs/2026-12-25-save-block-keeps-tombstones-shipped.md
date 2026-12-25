# NEXT_SESSION.md: a whole-block save keeps the tombstones it was not sent (#768)

Branch `fix/768-save-block-keeps-unseen-tombstones`, in the main checkout
(no worktree), base `e551af25` (`main`, the #1006 merge).

## (0) State at session start

The previous baton (`2026-12-25-resurrect-reclock-shipped.md`) was current:
PR #1006 (#769) had merged as `e551af25`, the techdebt loop had not run
since it went dry on 2026-12-24, and `main` was clean.

Its item 1 is done: #769 carries a "closed in code" comment, and #744 and
#761 are closed (both fixes verified on `main` first: `4f4b7dbb`,
`c81883a5`).

Tracker now, 110 open issues:

| Label | Count |
|---|---|
| `loop:ready` | 0 |
| `loop:blocked` | 11 |
| `loop:needs-human` | 88 |
| `loop:epic` | 6 |
| no `loop:*` label | 5 (#1007-#1011) |

## (1) What shipped

| SHA | What |
|---|---|
| `e90d7575` | #768: a `save_block` update carries forward the tombstones it was not sent. |
| next commit | ROADMAP and README entries, and this handoff. |

**#768.** `read_block(.., include_deleted = false)` hides tombstoned
records. A whole-block `save_block` update removed every record missing
from its input, so a caller that read, edited and saved a block erased
deletions it was never shown. Core's block merge keeps a record held by one
side only, so a peer still holding the pre-deletion live copy brought the
record back at the next concurrent sync.

The issue asked for a decision: carry the tombstones forward, or keep
removal and document that a whole-block caller must read with
`include_deleted = true`. **I took carry-forward, which was the previous
baton's recommendation, and it is yours to overrule at review.** Reason: a
caller cannot mean to erase a deletion it was not shown, and no path that
drops a tombstone merges correctly.

What changed:

- `ffi/secretary-ffi-bridge/src/save/input.rs::BlockInput::into_block_plaintext`:
  on an update, every prior record that is tombstoned and absent from the
  input is appended unchanged (death clock, `unknown`, clocks), after the
  records the caller sent.
- A live record left out is still removed. Sending a tombstoned record's
  `record_uuid` still restores it, once (it is rebuilt, not also carried).
- There is no longer any way to drop a tombstone through `save_block`.
- Docs: the bridge `save_block` doc, and one paragraph each in the uniffi
  wrapper, the UDL and the pyo3 wrapper.
- No spec, wire or FFI-signature change.

Reach: no app calls whole-block `save_block` on a user block. The only
production caller is `write_settings` (one live record). So this closes the
hole for a foreign or future caller of the uniffi / pyo3 function.

Tests (TDD: both new tests failed first; the merge test failed with the
peer's live copy winning):

- `save::tests::an_update_removes_an_omitted_live_record_and_keeps_an_omitted_tombstone`:
  through the real save on disk. Replaces
  `an_update_removes_a_record_left_out_of_the_input`, which omitted the
  tombstone and asserted it was gone.
- `save::tests::a_carried_tombstone_keeps_the_record_deleted_against_a_peers_live_copy`:
  a concurrent `merge_block` against the peer's pre-deletion live copy, in
  both orders.
- `save::tests::an_insert_writes_only_the_records_it_is_sent`.
- `save::tests::an_update_carries_forward_what_the_caller_cannot_see` now
  also asserts the record count, so a restored tombstone is not duplicated.

**Gates** (by exit code, all 0):

- `cargo test --release --locked --workspace --no-fail-fast`: 2546 passed,
  0 failed, 27 ignored (2544 before).
- `cargo build --release --locked --workspace`;
  `cargo clippy --release --locked --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates.
- `check-error-payload-hygiene.py`, `check-secret-slot-hygiene.sh`,
  `check-test-support-placement.py`, `check-lean-binding.sh`, each with
  `--self-test` first.
- The Swift and Kotlin conformance runners (38/38 each), because the UDL
  doc comment for `save_block` changed.
- Not run: `conformance.py`, the differential replay, the ffi-py pytest
  suite (its change is one doc comment), `:kit` / `:app` Gradle builds (no
  signature change), and no on-device pass.

**Mutations** (`scripts/mutate.py`, spec in the session scratchpad;
`--self-test` 22/22 first; exit 0, tree restored). All three
`RED_AS_EXPECTED`, live by artifact, gate `cargo test --release --locked -p
secretary-ffi-bridge --lib save::`:

| Mutation | Reds |
|---|---|
| the carry-forward is dropped (`drop(unseen)`) | `an_update_removes_an_omitted_live_record_...`, `a_carried_tombstone_keeps_the_record_deleted_...` |
| live records are carried too (no `x.tombstone &&`) | `an_update_removes_an_omitted_live_record_...` |
| a tombstone the caller sent is carried as well | `an_update_carries_forward_what_the_caller_cannot_see` |

**Filed:** #1012, the live half of the same hole. A live record left out of
an update is removed with no tombstone, so a peer's copy brings it back.
Needs a ruling (tombstone it, document it, or refuse).

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #768.
2. **#770: `save_block` accepts two `RecordInput`s with one `record_uuid`.**
   Recommendation: reject at the two binding wrappers as `InvalidArgument`
   (the wrapper-validation convention), with no spec edit. Acceptance: a
   uniffi test and a pyo3 test each send a repeat and get `InvalidArgument`;
   the bridge proptest draws a repeat on purpose.
3. **#771: `save_block` over a trashed block's uuid writes a live block.**
   Recommendation: refuse. This needs a new `FfiVaultError` variant, which
   is a workspace-wide exhaustive-match change (uniffi, pyo3, the Swift and
   Kotlin `ConformanceErrors` harnesses); run both conformance scripts and
   build `:kit` and `:app`.
4. **#1012: an omitted live record is removed with no tombstone.** Needs
   your ruling first. If the ruling is "tombstone it", the change sits
   beside this PR's in `into_block_plaintext`. Acceptance for that ruling:
   an update that omits a live record leaves it tombstoned at the write
   clock, and a merge against a peer's live copy keeps it deleted.
5. **#753 / #754: the open-time §10 check skips a corrupt or mismatched
   sync-state file silently.** Needs your ruling on the fail direction (the
   repair path already fails closed, #384). Security-relevant: rollback
   detection is off at open while the file stays bad.
6. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
   - Delete a record, restore it, sync against a second device. The fields
     are still there on both. (#769.)
7. **The five issues the PR #1006 review filed** (#1007-#1011). None has a
   `loop:*` label yet. #1007 and #1011 need a ruling; #1008 and #1010 are
   implementable as written.
8. **The rest of `loop:needs-human`** (88). The ones that are spec rulings:
   #833, #797, #668, #693, #580, #1000. `gh issue list --label
   loop:needs-human` has the full list; each carries a one-line triage
   comment saying what it waits on.

## (3) Open decisions and risks

- **The #768 decision (carry forward, not document) was mine.** See (1).
- A tombstone can no longer be removed from a block through `save_block`.
  No other bridge path removes a record (checked by grep; `move_record`
  tombstones its source), so a block's tombstones only grow. That was
  already true for every app path.
- A carried tombstone is cloned from the prior plaintext. A well-formed
  tombstone has no fields; a malformed one that still holds field values
  is cloned with them (into zeroize-typed fields).
- #1012 is open: the same save still removes an omitted live record in a
  way a concurrent sync undoes.
- Carried over from the previous baton, unchanged: a restore or edit can
  carry a clock ahead of this device's wall clock; edit and delete still
  stamp the raw wall clock (#1011, #1007); records restored by a build
  before #769 still hold dead fields (#1009).
- #666 is "mostly fixed" (`c98e932d`); the residue is
  `UnknownValue::from_canonical_cbor` not running the walk. Close or split.
- Stale worktrees not touched: two detached ones under
  `.claude/worktrees/`. (`.worktrees/spec-895` and `.worktrees/techdebt-loop`
  are gone from `git worktree list`.)
- `crypto/kem.rs` is 518 lines, the only `core/src` file past 500.
- Carried over: CodeQL alerts from file moves may re-report at new paths;
  `spec_test_name_freshness.py` is not a gate (#642 / #607).

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/768-save-block-keeps-unseen-tombstones, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/768-save-block-keeps-unseen-tombstones --json number -q '.[0].number')"
cargo test --release -p secretary-ffi-bridge --lib save::
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#768, then start #770.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
