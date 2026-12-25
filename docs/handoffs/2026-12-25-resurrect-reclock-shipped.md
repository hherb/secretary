# NEXT_SESSION.md: restoring a deleted record keeps its fields (#769)

Branch `fix/769-resurrect-reclocks-fields`, in the main checkout (no
worktree), base `cc18edc4` (`main`, the #998 merge).

## (0) State at session start

The previous baton (`2026-12-12-decode-tests-split-shipped.md`) was two
weeks stale. Its items 1-3 (#686, #630, #813) are merged and closed. The
techdebt loop landed about 200 PRs after it and went dry on 2026-12-24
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
whose decision an earlier owner ruling already covers.

## (1) What shipped

| SHA | What |
|---|---|
| `82402261` | #769: `resurrect_record` re-clocks the fields the death clock covers. |
| next commit | ROADMAP and README entries, and this handoff. |

**#769.** `ffi/secretary-ffi-bridge/src/edit/tombstone.rs::resurrect_record`
cleared `tombstone` and bumped `last_mod_ms`, and left every field's
`last_mod` at or before the preserved `tombstoned_at_ms`. crypto-design
§11.3's staleness filter drops such a field from a live record, so a
restored record showed its fields on the restoring device and lost all of
them on its first merge (`merge_record(r, r)` is enough).

The issue asked for a decision: re-clock the kept fields, or drop them.
**I took re-clock, and it is yours to overrule at review.** Reasons: it is
the ruling #767 made for the same shape in `rebuild_record`; the function's
own doc and its test (`..._keeps_fields`) say the fields come back; and
§11.3 calls a live edit after a tombstone "a deliberate undelete". Dropping
them would make Restore produce an empty record.

What changed:

- `edit/rebuild.rs`: the staleness rule is now one `pub(super) fn
  alive_under(last_mod, death_clock)`, used by `rebuild_record` (which had
  it inline) and by the new code, so the two cannot drift.
- `edit/tombstone.rs`: a pure `reclock_dead_fields(record, device_uuid,
  now_ms)`, called by `resurrect_record`. A field at or before the death
  clock gets `last_mod = now_ms` and the restoring device's uuid. A field
  already alive keeps its clock and author, so a restore cannot win a
  field-level race it has no part in. Values and `unknown` are untouched.
- No spec, wire or FFI-signature change. Desktop, iOS and Android all
  restore through this one bridge function.

Tests (TDD: the round-trip assertion failed first, with the field at
`(1000, device 07)` where `(3000, device 09)` was wanted):

- `edit::tombstone::tests::reclock_dead_fields_moves_exactly_the_fields_a_merge_would_drop`:
  fields before, at and after the death clock; then a self-merge keeps all
  three.
- `edit::tombstone::tests::tombstone_then_resurrect_preserves_unknown_and_death_clock`
  now restores from a second device and asserts the field's clock and
  author, and that a merge keeps the field.

**Gates** (by exit code, all 0):

- `cargo test --release --workspace --no-fail-fast`: 2539 passed, 0
  failed, 27 ignored.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates.
- `check-error-payload-hygiene.py` and `check-secret-slot-hygiene.sh` (OK).
- Not run: the Swift and Kotlin conformance runners, `conformance.py`, the
  differential replay (no FFI signature, codec or spec change), and no
  on-device restore.

**Mutations** (`scripts/mutate.py`, spec in the session scratchpad, exit
0, tree restored). All three `RED_AS_EXPECTED`, live by artifact:

| Mutation | Gate | Reds |
|---|---|---|
| drop the `reclock_dead_fields` call | `--lib edit::tombstone` | the round-trip test |
| `last_mod > death_clock` -> `>=` | `--lib edit::` | the unit test, and `rebuild`'s `a_field_dead_under_the_death_clock_is_re_clocked_even_if_unchanged` |
| drop `field.device_uuid = device_uuid` | `--lib edit::tombstone` | the unit test and the round-trip test |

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
7. **The rest of `loop:needs-human`** (86 after this PR and the two
   closures). The ones that are spec rulings: #833, #797, #668, #693, #580,
   #1000. `gh issue list --label loop:needs-human` has the full list; each
   carries a one-line triage comment saying what it waits on.

## (3) Open decisions and risks

- **The #769 decision (re-clock, not drop) was mine.** See (1).
- A restore with a clock at or behind the death clock (`now_ms <=
  tombstoned_at_ms`, a device whose wall clock went backwards) leaves the
  re-clocked fields dead to the merge. That is the bridge's existing
  monotonic-clock assumption, now stated in `resurrect_record`'s doc; not
  new, not fixed.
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
