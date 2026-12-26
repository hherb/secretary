# NEXT_SESSION.md: a whole-block save refuses a repeated `record_uuid` (#770)

Branch `fix/770-save-block-rejects-repeated-record-uuid`, in the main
checkout (no worktree), base `c90a8ea9` (`main`, the #1013 merge).

## (0) State at session start

The previous baton (`2026-12-25-save-block-keeps-tombstones-shipped.md`)
was current: PR #1013 (#768) had merged as `c90a8ea9`, the techdebt loop
had not run since it went dry on 2026-12-24, and `main` was clean.

Its item 1 is done: #768 carries a "closed in code" comment.

Tracker now, 110 open issues (114 with #1014 and #1016-#1018, filed since):

| Label | Count |
|---|---|
| `loop:ready` | 0 |
| `loop:blocked` | 11 |
| `loop:needs-human` | 88 |
| `loop:epic` | 6 |
| no `loop:*` label | 5 (#1007-#1011), plus #1014 (#1016-#1018 are labelled) |

## (1) What shipped

| SHA | What |
|---|---|
| `56351180` | #770: `save_block` refuses two records with one `record_uuid`, at both binding wrappers. ROADMAP and README entries. |
| the commit after it | This handoff. |

**#770.** Neither the bridge nor core deduplicated `record_uuid` within one
`BlockInput`. `save_block` wrote both copies, and the next block merge
indexes records by uuid (`conflict/block.rs`), so it kept one.

The issue asked for a decision: reject at the binding wrappers, and/or
state a uniqueness rule in vault-format §6. **I took wrapper rejection with
no spec edit, which was the previous baton's recommendation, and it is
yours to overrule at review.**

What changed:

- `ffi/secretary-ffi-bridge/src/save/uniqueness.rs` (new, 71 lines):
  the pure `first_repeated_record_uuid(uuids) -> Option<usize>`. It
  returns the position of the first uuid that repeats an earlier one.
  Exported from the bridge crate.
- The uniffi wrapper (`namespace/mod.rs::save_block`) returns
  `VaultError::InvalidArgument`. The pyo3 wrapper (`save.rs::save_block`)
  raises `ValueError`, before it clones any field value.
- Both use the detail `input.records[<index>] repeats an earlier
  record_uuid`, from a new `detail::repeated_record_uuid(index)` in each
  wrapper's `detail.rs`. The index is the later copy's position. The uuid
  is not rendered.
- Both checks run before the bridge is called, so nothing is written.
- The bridge's own `save_block` does not check. It has no
  `InvalidArgument`, and its only caller besides the two wrappers is
  `write_settings` (one record). Its doc and `BlockInput.records` state the
  rule.
- Docs: the UDL (`save_block` and `RecordInput`), and the `# Errors`
  section of each wrapper.
- No spec, wire or FFI-signature change. `docs/vault-format.md` still has
  no uniqueness rule for the records of a block, and core's block decoder
  still accepts a repeat. See (3).

Tests (TDD: the three bridge tests that expect a repeat failed first,
against a stub returning `None`):

- `save::uniqueness::tests`: three unit tests, and the proptest
  `a_planted_repeat_is_found_where_it_was_planted`, which plants one
  repeat in a list of distinct uuids and expects its position back.
- `namespace::tests::save_block_repeated_record_uuid_returns_invalid_argument`
  (uniffi), on a temp copy of `golden_vault_001`.
- `test_save_block_repeated_record_uuid_raises_value_error` (pytest),
  which also asserts the block count did not move.
- `detail::tests::repeated_record_uuid_renders_the_index`, in both
  wrapper crates.

**Gates** (by exit code, all 0, on the tree that was committed):

- `cargo test --release --locked --workspace --no-fail-fast`: 2554 passed,
  0 failed, 27 ignored (2547 on `main`).
- `cargo build --release --locked --workspace`;
  `cargo clippy --release --locked --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates.
- `check-error-payload-hygiene.py`, `check-secret-slot-hygiene.sh`,
  `check-test-support-placement.py`, `check-lean-binding.sh`, each with
  `--self-test` first.
- The ffi-py pytest suite, with the CI command's `--reinstall-package`:
  142 passed.
- The Swift and Kotlin conformance runners (38/38 each), because the UDL
  doc comments changed.
- Not run: `conformance.py` and the differential replay (no core or spec
  change), `check-ci-wiring.py`, `:kit` / `:app` Gradle builds (no
  signature change), and no on-device pass.

**Mutations** (`scripts/mutate.py`, spec in the session scratchpad;
`--self-test` 22/22 first; exit 0, tree restored). All three
`RED_AS_EXPECTED`, live by artifact:

| Mutation | Gate | Reds |
|---|---|---|
| the helper reports the constant ordinal 1 | `cargo test -p secretary-ffi-bridge --lib save::uniqueness` | `a_repeat_is_reported_at_the_later_position` (the row named one; `the_first_of_several_repeats_is_reported` also reds, and so does the proptest whenever it plants elsewhere) |
| the uniffi wrapper does not check | `cargo test -p secretary-ffi-uniffi --lib save_block_repeated_record_uuid` | `save_block_repeated_record_uuid_returns_invalid_argument` |
| the pyo3 wrapper does not check | `uv run ... pytest -k repeated_record_uuid` | `test_save_block_repeated_record_uuid_raises_value_error` |

The third gate installs a mutated build into ffi-py's venv. I rebuilt it
from the restored tree afterwards (`--reinstall-package`, 10 `save_block`
tests green).

**Review.** Four review agents (code, tests, comments, error handling) ran
on PR #1015 and found no defect in the new code. Fixed from their findings:

- The uniffi test now also asserts that `manifest.cbor.enc` is unchanged.
  Before, a check moved to after the bridge call would have passed it.
- The uniffi `RecordInput` and `BlockInput` docs and the pyo3 `BlockInput`
  doc state the rule the UDL already stated for `RecordInput`. The binding
  `save_block` docs now say that a repeat can come from the vault: a block
  that already holds one reads back with both copies, and saving both is
  refused.
- README, ROADMAP and this file no longer read as if #770 made a repeat
  impossible through the bindings. It did not; see #1016 in (3).

Filed from the review: #1016 (`append_record` and `move_record` accept a
uuid the block already holds), #1017 (Android's error banner says "Couldn't
read the vault" for a refused write), #1018 (stale payload-guard census
figures in `CLAUDE.md` and the guard). #833 has a comment: the same symptom
is reachable inside one block.

The gates above were re-run after these fixes, all exit 0: 2554 Rust tests,
142 pytest, 38/38 on both conformance runners, plus `check-ci-wiring.py`.
A mutation that writes first and refuses afterwards (uniffi wrapper) is
`RED_AS_EXPECTED` on the strengthened test.

**Filed:** #1014 (`ffi/secretary-ffi-py/tests/test_smoke.py` is
1236 lines). `ffi/secretary-ffi-uniffi/src/namespace/mod.rs`
is now 1162 lines; #737 already tracks it.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #770.
2. **#771: `save_block` over a trashed block's uuid writes a live block.**
   Recommendation: refuse. This needs a new `FfiVaultError` variant, which
   is a workspace-wide exhaustive-match change (uniffi, pyo3, the Swift and
   Kotlin `ConformanceErrors` harnesses); run both conformance scripts and
   build `:kit` and `:app`. **#1016** needs a new variant too, so the two
   could share a PR. Acceptance: a bridge test saves over a uuid
   that is only in `manifest.trash` and gets the new error, with the block
   file and manifest unchanged; one test per binding sees the projected
   error.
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
6. **The five issues the PR #1006 review filed** (#1007-#1011). None has a
   `loop:*` label yet. #1007 and #1011 need a ruling; #1008 and #1010 are
   implementable as written.
7. **The rest of `loop:needs-human`** (88). The ones that are spec rulings:
   #833, #797, #668, #693, #580, #1000. `gh issue list --label
   loop:needs-human` has the full list; each carries a one-line triage
   comment saying what it waits on.

## (3) Open decisions and risks

- **The #770 decision (wrapper rejection, no spec edit) was mine.** See (1).
- **The rule is a binding-level rule, not a format rule.** A block with a
  repeated `record_uuid` still decodes, and a client can still write one:
  through `append_record` or `move_record` in these same bindings (#1016,
  not reachable from the shipped apps, which mint a fresh uuid), or by not
  using the bindings at all. Stating it in vault-format
  §6 would bind other writers, and making core's decoder reject it would
  narrow a v1-frozen reader. Neither is done.
- **The bridge's `save_block` trusts its caller on this.** A new direct
  caller in the bridge or the desktop crate that builds a `BlockInput`
  from outside input must call `first_repeated_record_uuid` itself.
  Nothing enforces that.
- Carried over from the previous baton, unchanged: #1012 is open (an
  omitted live record is removed in a way a concurrent sync undoes); a
  restore or edit can carry a clock ahead of this device's wall clock;
  edit and delete still stamp the raw wall clock (#1011, #1007); records
  restored by a build before #769 still hold dead fields (#1009).
- #666 is "mostly fixed" (`c98e932d`); the residue is
  `UnknownValue::from_canonical_cbor` not running the walk. Close or split.
- Stale worktrees not touched: two detached ones under
  `.claude/worktrees/`.
- `crypto/kem.rs` is 518 lines, the only `core/src` file past 500.
- `ffi/secretary-ffi-bridge/src/save/tests.rs` is 469 lines, untouched
  this session. The #771 tests will take it past 500; split it then.
- Carried over: CodeQL alerts from file moves may re-report at new paths;
  `spec_test_name_freshness.py` is not a gate (#642 / #607).

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/770-save-block-rejects-repeated-record-uuid, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/770-save-block-rejects-repeated-record-uuid --json number -q '.[0].number')"
cargo test --release -p secretary-ffi-bridge --lib save::
cargo test --release -p secretary-ffi-uniffi --lib save_block_repeated_record_uuid
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#770, then start #771.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
