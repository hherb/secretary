# NEXT_SESSION.md: restoring a deleted record keeps its fields (#769)

Branch `fix/769-resurrect-reclocks-fields`, in the main checkout (no
worktree), base `cc18edc4` (`main`, the #998 merge).

## (0) State at session start

The previous baton (`2026-12-12-decode-tests-split-shipped.md`) was two
weeks stale. Its items 1-3 (#686, #630, #813) are merged and closed. The
techdebt loop landed about 130 PRs after it and went dry on 2026-12-24
(`~/.secretary-loop/run-20261224-102531`: 26 merged, 1 skipped, 0 failed).

Tracker at session start, 106 open issues, all triaged:

| Label | Count |
|---|---|
| `loop:ready` | 0 |
| `loop:blocked` | 11 |
| `loop:needs-human` | 89 |
| `loop:epic` | 6 |

So nothing is left that the loop can take without a decision. This session
took one `needs-human` issue from the old baton's carried-over list (#769)
whose decision an earlier review already took for the sibling path (PR
#767, for #766).

## (1) What shipped

| SHA | What |
|---|---|
| `82402261` | #769: `resurrect_record` re-clocks the fields the death clock covers. |
| `7d94f4dc` | ROADMAP and README entries, and this handoff. |
| `97f32a8a` | The PR #1006 review's fixes: live writes are clocked past the death clock. See "Review round" below. |
| next commit | ROADMAP, README and this handoff brought up to the review round. |

**#769.** `ffi/secretary-ffi-bridge/src/edit/tombstone.rs::resurrect_record`
cleared `tombstone` and bumped `last_mod_ms`, and left every field's
`last_mod` at or before the preserved `tombstoned_at_ms`. crypto-design
§11.3's staleness filter drops such a field from a live record, so a
restored record showed its fields on the restoring device and lost all of
them on its first merge (`merge_record(r, r)` is enough).

The issue asked for a decision: re-clock the kept fields, or drop them.
**I took re-clock, and it is yours to overrule at review.** Reasons: it is
the call PR #767's review made for the same shape in `rebuild_record`
(#766; not an owner ruling); the function's
own doc and its test (`..._keeps_fields`) say the fields come back; and
§11.3 calls a live edit after a tombstone "a deliberate undelete". Dropping
them would make Restore produce an empty record.

What changed:

- `edit/rebuild.rs` holds three pure helpers that `rebuild_record` and
  `resurrect_record` share, so the two cannot drift: `alive_under(last_mod,
  death_clock)` (the staleness rule, which `rebuild_record` had inline),
  `death_clock_of(record)` and `live_write_clock(now_ms, death_clock)`.
- `edit/tombstone.rs`: a pure `resurrect(record, device_uuid, now_ms)`,
  called by `resurrect_record`. A field at or before the death clock gets
  the write clock and the restoring device's uuid. A field already alive
  keeps its clock and author; a well-formed tombstone has none, so in
  practice every field is re-clocked. Values and `unknown` are untouched.
- No spec, wire or FFI-signature change. Desktop, iOS, macOS and Android
  all restore through this one bridge function.

**Review round (PR #1006).** Four reviewers; one important finding, which
three of them reached independently:

- **A restore from a clock at or behind the death clock still lost the
  fields.** The death clock is the *deleting* device's wall clock, so the
  restoring device's can read at or behind it with no clock going
  backwards (the first version of this handoff called it "a device whose
  wall clock went backwards", which understated it). Stamped raw, the
  restored fields were still dead to the merge, and a peer holding the
  tombstone won the merge and undid the restore. The first commit also
  made one sub-case worse, by moving a field's clock backwards.
- Fix: a live write to a record with a death clock is clocked at
  `max(now_ms, death_clock + 1)` (`live_write_clock`). That is §11.3's own
  definition of a resurrection (`T_r > tombstoned_at_ms`). `resurrect` uses
  it for `last_mod_ms` and the re-clocked fields, and `rebuild_record` for
  `last_mod_ms` and every field it clocks, or the next edit from the same
  slow clock would write dead fields again. `save_plaintext` still gets the
  raw `now_ms`, so block and manifest stamps are unchanged.
- `death_clock_of` reads a tombstoned record's death clock as the later of
  `tombstoned_at_ms` and `last_mod_ms`, which is what core's merge reads
  (`clamp_death_clock`). They are equal in every tombstone the bridge
  writes; decode does not check it.
- Doc fixes: the pyo3 and uniffi wrapper docs and the UDL summary now
  mention the re-clock, the "already alive" wording says when it can
  happen, and the ROADMAP says the restore wins last-write-wins.
- Filed, not fixed here: #1007 (the spec does not state the writer rule),
  #1008 (sync `KeepLocal` can be undone on the deleting device), #1009
  (records an earlier build already restored), #1010 (iOS, macOS and
  Android restore an emptied tombstone with no warning), #1011 (edit and
  delete still stamp the raw wall clock).

Tests (TDD: the round-trip assertion failed first, with the field at
`(1000, device 07)` where `(3000, device 09)` was wanted; the five
review-round tests failed first against stubs of the two new helpers):

- `edit::tombstone::tests::resurrect_reclocks_exactly_the_fields_a_merge_would_drop`:
  fields before, at and after the death clock; then a self-merge keeps all
  three.
- `...::a_restore_from_a_clock_at_or_behind_the_death_clock_still_survives_a_merge`:
  restore at and behind the death clock, merged in both orders against the
  peer's tombstone (the restore wins, fields kept) and a later delete (the
  delete wins).
- `...::a_restore_clears_the_death_clock_core_reads_off_a_malformed_tombstone`.
- `edit::tombstone::tests::tombstone_then_resurrect_preserves_unknown_and_death_clock`
  now restores from a second device and asserts the field's clock and
  author, and that a merge keeps the field.
- `edit::rebuild::tests`: `a_save_from_a_clock_at_or_behind_the_death_clock_is_clocked_past_it`,
  `the_clock_rules_at_their_edges`,
  `a_tombstoned_records_death_clock_is_the_later_of_its_two_clocks`.

**Gates** (by exit code, all 0; re-run after the review round):

- `cargo test --release --locked --workspace --no-fail-fast`: 2544 passed,
  0 failed, 27 ignored (2539 before the review round's five tests).
- `cargo build --release --locked --workspace`;
  `cargo clippy --release --locked --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates.
- `check-error-payload-hygiene.py` and `check-secret-slot-hygiene.sh`
  (`--self-test` first), `check-test-support-placement.py`,
  `check-lean-binding.sh`.
- The Swift and Kotlin conformance runners (38/38 each), because the UDL
  doc comment for `resurrect_record` changed.
- Not run: `conformance.py`, the differential replay, the ffi-py pytest
  suite (its change is one doc comment), and no on-device restore.

**Mutations** (`scripts/mutate.py`, spec in the session scratchpad;
`--self-test` 22/22 first; exit 0, tree restored). Re-run after the review
round against the final code. All eleven `RED_AS_EXPECTED`, live by
artifact, gate `cargo test --release --locked -p secretary-ffi-bridge --lib
edit::`:

| Mutation | Reds |
|---|---|
| `resurrect_record` does not call `resurrect` | the round-trip test |
| `last_mod > death_clock` -> `>=` | `resurrect_reclocks_exactly_...`, `rebuild`'s `a_field_dead_under_the_death_clock_is_re_clocked_even_if_unchanged`, `the_clock_rules_at_their_edges` |
| drop `field.device_uuid = device_uuid` | `resurrect_reclocks_exactly_...` and the round-trip test |
| `live_write_clock` returns raw `now_ms` | `a_restore_from_a_clock_at_or_behind_...`, `a_save_from_a_clock_at_or_behind_...`, `the_clock_rules_at_their_edges` |
| `live_write_clock` clocks AT the death clock (no `+ 1`) | the same three |
| `death_clock_of` reads `tombstoned_at_ms` raw | `a_restore_clears_the_death_clock_core_reads_off_a_malformed_tombstone`, `a_tombstoned_records_death_clock_is_the_later_of_its_two_clocks` |
| `resurrect`: `last_mod_ms` stamped raw | `a_restore_from_a_clock_at_or_behind_...` |
| `resurrect`: fields stamped raw | `a_restore_from_a_clock_at_or_behind_...` |
| `rebuild_record`: `last_mod_ms` stamped raw | `a_save_from_a_clock_at_or_behind_...` |
| `rebuild_record`: a changed field stamped raw | `a_save_from_a_clock_at_or_behind_...` |
| `rebuild_record`: an added field stamped raw | `a_save_from_a_clock_at_or_behind_...` |

**Tracker corrections.** Two `needs-human` issues were already fixed on
`main` before the loop labelled them; both now carry a "closed in code"
comment and can be closed:

- #744: `4f4b7dbb` (PR #750).
- #761: `c81883a5` (PR #765).

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #769 and close #744 and #761.
2. **#768: whole-block `save_block` drops tombstoned records the caller
   never saw.** Recommendation: carry them forward on an update (a caller
   that read with `include_deleted = false` cannot mean to erase a deletion
   it was never shown). Acceptance: a `save_block` update that omits a
   tombstoned record leaves it in the block with its death clock; a test
   merges the saved block with a peer's pre-deletion live copy and the
   record stays deleted; a live record the caller omits is still removed.
3. **#770: `save_block` accepts two `RecordInput`s with one `record_uuid`.**
   Recommendation: reject at the two binding wrappers as `InvalidArgument`
   (the wrapper-validation convention), with no spec edit. Acceptance: a
   uniffi test and a pyo3 test each send a repeat and get `InvalidArgument`;
   the bridge proptest draws a repeat on purpose.
4. **#771: `save_block` over a trashed block's uuid writes a live block.**
   Recommendation: refuse. This needs a new `FfiVaultError` variant, which
   is a workspace-wide exhaustive-match change (uniffi, pyo3, the Swift and
   Kotlin `ConformanceErrors` harnesses); run both conformance scripts.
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
   - New: delete a record, restore it, sync against a second device. The
     fields are still there on both. (#769.)
7. **The five issues the PR #1006 review filed** (#1007-#1011, listed in
   (1)). None is triaged into a `loop:*` label yet. #1007 and #1011 need a
   ruling; #1008 and #1010 are implementable as written.
8. **The rest of `loop:needs-human`** (86 after this PR and the two
   closures). The ones that are spec rulings: #833, #797, #668, #693, #580,
   #1000. `gh issue list --label loop:needs-human` has the full list; each
   carries a one-line triage comment saying what it waits on.

## (3) Open decisions and risks

- **The #769 decision (re-clock, not drop) was mine.** See (1).
- A restore or an edit can now carry a clock ahead of this device's wall
  clock: one past the death clock, when the deleting device's clock ran
  ahead. A later delete by a correct-clock peer stamped at or below that
  loses to the restore. Nothing clears a death clock of `u64::MAX`.
- Edit and delete still stamp the raw wall clock, so one that follows a
  faster-clock peer's write can lose last-write-wins (#1011). The spec
  states neither writer rule (#1007); both need your ruling.
- Records restored by a build before this fix are still on disk with dead
  fields and lose them at the next merge unless edited first (#1009).
- A restore now bumps the clocks of the fields it brings back, so it wins
  last-write-wins against a peer's edit of those fields made before the
  restore. That is the intended meaning of an undelete. A peer's *delete*
  after the restore still wins (the death clock is preserved and merges as
  `max`).
- #666 is "mostly fixed" (`c98e932d`); the residue is
  `UnknownValue::from_canonical_cbor` not running the walk. Close or split.
- Stale worktrees not touched this session, since other sessions were
  running: `.worktrees/spec-895` (its PR #998 is merged),
  `.worktrees/techdebt-loop`, and two detached ones under
  `.claude/worktrees/`.
- `crypto/kem.rs` is 518 lines, the only `core/src` file past 500. #813
  closed with it left as-is.
- Carried over: CodeQL alerts from file moves may re-report at new paths;
  `spec_test_name_freshness.py` is not a gate (#642 / #607).

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/769-resurrect-reclocks-fields, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/769-resurrect-reclocks-fields --json number -q '.[0].number')"
cargo test --release -p secretary-ffi-bridge --lib edit::
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#769, close #744 and #761, then start #768.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
