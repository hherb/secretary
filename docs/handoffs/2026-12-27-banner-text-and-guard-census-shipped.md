# NEXT_SESSION.md: the Android banner text and the payload guard's census (#1017, #1018)

Branch `fix/1017-1018-banner-text-and-guard-census`, in the main checkout (no
worktree), base `c5bfd0cd` (`main`, the #1020 merge).

## (0) State at session start

The previous baton (`2026-12-26-refuse-colliding-uuids-shipped.md`) was
current: PR #1020 (#771, #1016) had merged as `c5bfd0cd`, `main` was clean,
and no PR was open. The techdebt loop last ran on 2026-12-24 and ended dry.

Its item 1 is done: #771 and #1016 each carry a "closed in code" comment.
This session is its item 2, the two `loop:ready` issues.

Tracker now: 117 open issues (116 at session start, plus #1023 from the
review).

| Label | Count |
|---|---|
| `loop:ready` | 2 (#1017, #1018, both fixed by this PR) |
| `loop:blocked` | 11 |
| `loop:needs-human` | 89 |
| `loop:epic` | 6 |
| no `loop:*` label | 9 (#1007-#1011, #1014, #1019, #1021, #1023) |

## (1) What shipped

| SHA | What |
|---|---|
| `5055a5eb` | #1017: the Android browse banner's text for a refused write. |
| `068c21d0` | #1018: the payload guard's census text. Docs and comments only. |
| `8584b9f8` | The allowlist's Section 5 justifications (same stale counts), the ROADMAP entry and this handoff. |
| the commit after it | The PR #1022 review fixes, below. |

**#1017.** `ErrorBanner` in `BrowseScreen.kt` rendered every error except
`ReauthFailed` and `VaultChangedOnDisk` as "Couldn't read the vault:
<class name>". That included `InvalidArgument`, which a blank block name or
a move onto the source block sets without any read failing.

The text now comes from `browseErrorMessage` in
`android/vault-access/.../browse/BrowseErrorMessage.kt`, a pure function
like the existing `settingsErrorMessage`. `InvalidArgument` gets the fixed
sentence `INVALID_ARGUMENT_MESSAGE` ("That change can't be made. Check what
you entered and try again."). This banner never renders its `detail`,
because `RecordEditModel` can interpolate a decrypted field name into it.
(`RecordEditForm` still shows that text in the edit form; #473 and #476
track it.) `ReauthFailed` and `VaultChangedOnDisk` keep their old text.

The fallback changed in the review round. Failed saves, deletes, renames
and moves reach the same banner through `VaultBrowseModel.guardedWrite`
(`SaveCryptoFailure`, `RecordNotFound`, `BlockNotFound`, `FolderInvalid`,
`Failed`), so "Couldn't read the vault" was wrong for them too. It now
reads "Vault operation failed: <class name>", the same shape as the trash
and settings fallbacks.

Test: `BrowseErrorMessageTest` (6 tests, new). It failed to compile before
the function existed. One test pins that a detail of
`duplicate field name: hunter2` does not reach the text, and one that four
write-path errors are not worded as a failed read.

**#1018.** Every figure the issue lists had moved again since it was filed.
The E5 grep returns 12 hits today; the text said 9 and the issue said 11. So
the fix follows the issue's own advice: counts are dropped where the
conclusion does not need them, and line numbers become function or file
names. Re-measured, and each conclusion still holds:

| Claim | Old text | Measured now | New text |
|---|---|---|---|
| Bridge gated fields declared `Detail` | 27 | no `String` under a gated name anywhere in the bridge | "every gated payload field" |
| `detail::project` sites | 25 ffi-uniffi, 2 ffi-py | 27 and 2 | no count |
| ffi-uniffi's own gated initializers | 13 literals, 6 constructor calls | 14 and 7 | the two kinds, plus the constructor names (`repeated_record_uuid` added) |
| ffi-py bare `.into_string()` in `errors.rs` | 17 (11 `detail`, 6 other) | 19 (11 and 8), all `new_err(...)` arguments | no count; the receivers named |
| E5 composition census | 9 hits, 4 `.join` | 12 hits, 7 `.join`, zero live composition sites | the three kinds of hit; the stale transcript in `e5.py` is gone |
| Call sites of the six hint-forwarding helpers E3 sees | 54 | 58 (57 in ffi-uniffi, 1 in the bridge), a literal in the hint position at each | no count |
| Call sites of the three helpers E3 cannot see | 43 | 50, a literal in the hint position at each | no count; the third helper is `array32_into_or_value_error` (the text named the deleted `array32_or_value_error`) |
| Bridge pattern-bind census | 3 production binds; comment hits cited by line | the same 3 binds; the comment lines had moved; one new kind of hit, a `use crate::error::{detail, ..}` import | files named, the import listed |

Sites edited: `CLAUDE.md`, `scripts/check-error-payload-hygiene.py`,
`scripts/payload_guard/` (`rules/e3.py`, `rules/e5.py`, `roots.py`,
`selftest.py`, `decoys.py`, `controls/wrapper.py`), the doc comments on
`project` in both wrapper crates' `detail.rs`, and five justifications in
Section 5 of `scripts/error-payload-hygiene-allowlist.txt` (they cited 46
call sites of `uuid_from_vec`, now 50, and line numbers that had moved; the
row keys are unchanged). Two control descriptions in `controls/wrapper.py`
changed wording only.

**Review round (PR #1022).** Three reviewers; no critical finding. Fixed:

- The fallback wording, above.
- Counts the first pass missed: "all 27" gated fields in three places (29
  today), "34 production binds" and "37" in the guard header (single-line
  subtotals that `CLAUDE.md` already disowned), "ten live sites" under E5's
  `#[cfg(test)]` carve-out (11 today), and "24 `format!` sites" in `e5.py`.
  Each now states the conclusion without the number.
- `e5.py` listed `sync/` among the bridge directories that build filenames
  with `format!`; it holds none today.
- "Re-checked by script" cited a script that is not committed. The text now
  says what was done: the `field` argument of every call was re-read.
- The `array32_from_vec_into` allowlist row gave counts and then said none
  were given. Justification column only; the keys are byte-identical to
  `main`.
- The new KDoc said the detail "is never rendered"; that holds for this
  banner, not for the app.
- Edited paragraphs reflowed.

Filed: **#1023**, a blank block name leaves the dialog open, so the banner
from #1017 appears behind it until the dialog is cancelled.

**Gates** (by exit code, all 0):

- Android:
  `./gradlew :vault-access:test :browse-ui:testDebugUnitTest :app:assembleDebug`.
- `android/scripts/check-log-hygiene.sh`, `--self-test` first.
- `scripts/check-error-payload-hygiene.py`, `--self-test` first (190
  controls).
- `cargo fmt --all --check`.
- `cargo doc --no-deps --locked -p secretary-ffi-py -p secretary-ffi-uniffi`
  with `--document-private-items` and `RUSTDOCFLAGS="-D warnings"`.
- Not run: `cargo test --workspace` and clippy (the only Rust change is
  three doc-comment lines), the Android instrumented tests, and an
  on-device look at the banner. CI covers the first two.

No mutation run: #1017 adds one `when` arm and rewords the fallback, both
pinned by exact text, and #1018 changes no code.

**README.md:** not changed. Neither item is a feature or a status change.
**ROADMAP.md:** one entry added.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #1017 and #1018.
2. **#1019: a successor settings block shows in the block lists.** It can
   lose a secret: a login moved into a listed settings block is dropped by
   the next settings write. Implementable as written, and worth doing before
   the next release. Acceptance is in the issue.
3. **#1008, #1010, #1014** are implementable as written too (#1014 splits
   `test_smoke.py`).
4. **#1012: an omitted live record is removed with no tombstone.** Needs
   your ruling first. If the ruling is "tombstone it", the change sits in
   `BlockInput::into_block_plaintext`. Acceptance for that ruling: an
   update that omits a live record leaves it tombstoned at the write
   clock, and a merge against a peer's live copy keeps it deleted.
5. **#753: the open-time §10 check skips a corrupt or mismatched
   sync-state file silently.** Needs your ruling on the fail direction (the
   repair path already fails closed, #384). Security-relevant: rollback
   detection is off at open while the file stays bad. **#754** is its
   neighbour: with crash residue plus a stale sync baseline, open says
   repair, repair says corrupt and reset says repair.
6. **Manual GUI pass** (needs you at the devices; carried over, one item
   added):
   - Android: give a block a blank name, then cancel the dialog. The banner
     reads "That change can't be made. Check what you entered and try
     again." (#1017; it is hidden behind the dialog until then, #1023.)
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
   - Delete a record, restore it, sync against a second device. The fields
     are still there on both. (#769.)
7. **#1007, #1011** need a ruling. **#1021** needs one decision first: what
   a purged entry becomes when its block is trashed.
8. **The rest of `loop:needs-human`.** The ones that are spec rulings:
   #833, #797, #668, #693, #580, #1000.
   `gh issue list --label loop:needs-human` has the full list; each carries a one-line triage
   comment saying what it waits on.

## (3) Open decisions and risks

- **Both banner sentences are my wording** (the `InvalidArgument` one and
  the "Vault operation failed" fallback). The first is generic because
  `InvalidArgument` also arrives from the FFI for any refused argument, and
  the detail cannot be shown. Yours to reword at review; the test pins the
  constant, so a reword is a one-line change.
- **`TrashErrorBanner` still builds its text inline** in `TrashScreen.kt`.
  Its fallback ("Trash operation failed: <class>") is not wrong for a
  refused write, so it was left alone.
- **The census text now has fewer numbers to go stale, not none.** The
  three production pattern binds are still cited by line
  (`conversions.rs:25`, `:27`, `detail.rs:343`; all three checked current),
  and "six" and "three" forwarding helpers are still counted. Not
  re-measured in this PR: `selftest.py`'s "46 violations", `CLAUDE.md`'s
  44 and 40 multi-line bind totals, and `e5.py`'s "~9 allowlist entries".
  No gate checks any of them.
- **"A literal at each call site" was checked by a session script**, which
  reads the argument in the hint position of each production call of the
  nine helpers. It treats everything before a file's first `#[cfg(test)]`
  as production, and it is not committed, so the next added call site is
  still checked by review only (#498 owns the structural fix).
- Carried over from the previous baton, unchanged:
  - Refusing an insert over a trashed uuid (rather than clearing the trash
    entry) was a recommendation, not your ruling. §11.6 supports it.
  - The successor-uuid scheme for a purged settings block has to stay as it
    is once released. It is documented in the bridge only.
  - A peer on an older build can still write a uuid into both lists, or a
    repeated record uuid. Nothing on the read side rejects either.
  - The bridge's `save_block` does not check for repeats inside one
    `BlockInput` (the binding wrappers do, #770); edit and delete still
    stamp the raw wall clock (#1011, #1007); records restored by a build
    before #769 still hold dead fields (#1009).
  - #666 is "mostly fixed" (`c98e932d`); the residue is
    `UnknownValue::from_canonical_cbor` not running the walk. Close or
    split.
  - Two stale detached worktrees under `.claude/worktrees/`, not touched.
  - `crypto/kem.rs` is 518 lines, the only `core/src` file past 500.
  - `spec_test_name_freshness.py` is not a gate (#642 / #607).

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/1017-1018-banner-text-and-guard-census, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/1017-1018-banner-text-and-guard-census --json number -q '.[0].number')"
(cd android && ./gradlew :vault-access:test --tests 'org.secretary.browse.BrowseErrorMessageTest')
uv run scripts/check-error-payload-hygiene.py --self-test && uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#1017 and #1018, then start item 2 (#1019).

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
