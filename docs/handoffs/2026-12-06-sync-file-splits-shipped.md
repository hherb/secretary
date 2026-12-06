# NEXT_SESSION.md: three `core/src/sync` files split under 500 lines (#777, #784)

Branch `refactor/777-784-sync-splits`, in the main checkout (no worktree),
base `5f44accd` (`main`, the #794 merge for #788). The PR is #800.

At session start #794 had merged. Its local branch was deleted and #788 got
its "closed in code" comment.

## (1) What shipped

| SHA | What |
|---|---|
| `5b26c17f` | `prepare.rs` 728 -> 483: `prepare/veto.rs` (88), `prepare/block_inputs.rs` (178). #777. |
| `8721fa60` | `ingest.rs` 606 -> 375: `ingest/manifest_copies.rs` (244). #784. |
| `6f78af75` | `commit/write.rs` 519 -> 276: `commit/block_rewrite.rs` (262). |
| `933928e0` | Doc citations, the allowlist census, ROADMAP. |
| `fae6f496` | This handoff. |
| review fix | PR #800 review: doc and comment corrections only (below). |

**All three are verbatim moves. No behaviour changed.** Line counts are
`wc -l` at the head of the branch.

- **`prepare.rs` (#777).** `tombstone_veto_set` and `last_modifier_device`
  went to `prepare/veto.rs`. `BlockReaderKeys`, `derive_block_reader_keys`,
  `decrypt_block_envelope` and `parent_block_clock` went to
  `prepare/block_inputs.rs`. `merge_error` and `prepare_merge` stay.
  `prepare.rs` imports the four functions privately, so the two test
  modules' `use super::...` lines did not change.
- **`ingest.rs` (#784).** The manifest side moved, not the block side #784
  suggested first: `authenticate_manifest_envelope`,
  `enumerate_manifest_siblings`, `MAX_MANIFEST_SIZE` and
  `ingest_manifest_copies` went to `ingest/manifest_copies.rs`. That side
  calls nothing else in `ingest.rs`, so it needed no wiring to the private
  `new_blocks` / `block_files` modules. `ingest.rs` re-exports
  `ingest_manifest_copies`, so `vault/trashed_elsewhere.rs` is untouched.
  `ingest/tests.rs` gained one `use` line.
- **`commit/write.rs`.** `OwnerKeyBag`, `NewBlockEntry`,
  `written_block_clocks` and `rewrite_one_block` went to
  `commit/block_rewrite.rs`.

**How "verbatim" was checked.** `scratchpad/split.py` cut exact line ranges
out of `git show HEAD:<file>` and refused any non-blank line that was
neither kept nor moved. Afterwards a multiset diff of whitespace-stripped
lines, old file against the files it became, showed only these kinds of
line: `use`, `mod`, module-doc headers, `pub(super)` on the items and
fields the parent now reaches, four doc links (`[`prepare_merge`]` and
`[`commit_with_decisions`]` gained `super::`; `[`MAX_MANIFEST_SIZE`]`
became plain code text; and the pre-existing unresolved
`[`BlockEnvelope.bytes`]` became `BlockEnvelope::bytes`), and rustfmt's
re-wrap of `OwnerKeyBag::derive`'s signature.

**Docs that cited the moved lines.**

- `ffi-secret-handling-internal.md`, `side-channel-audit-internal.md` and
  `memory-hygiene-audit-internal.md` cited `sync/prepare.rs:169` and
  `sync/commit/write.rs:237` for the `x_sk_bytes` / `ed_sk_bytes`
  copy-wrap-zeroize sites. Both line numbers were already wrong. They now
  cite `prepare/block_inputs.rs:74` and `commit/block_rewrite.rs:64`.
- `scripts/error-payload-hygiene-allowlist.txt`: the `InvalidArgument`
  entry said 10 constructions in four files. It was stale before this
  branch (#759, #781 and #783 added producers). I re-read every producer: 13
  production sites in seven files, plus one test. Each passes a literal, a
  `&str` hint fed by literals, a `[u8; 16]` uuid, or the `ConflictError`
  fold. The entry's claim (no vault plaintext) still holds.
- The dated #474 design spec keeps its as-shipped line numbers, with a note
  that the sites have moved.

**Gates** (judged by exit code, run after the last Rust edit except where
noted):

- Lib test-name set: `cargo test -p secretary-core --lib -- --list` before
  and after, sorted and diffed. Identical, 738 names.
- `cargo test --release --locked --workspace --no-fail-fast`: exit 0, 114
  binaries, 2450 passed, 0 failed, 26 ignored (same as #794).
- Differential replay, clippy `-D warnings` (workspace, `--tests`),
  `cargo fmt --check`, rustdoc `-D warnings`: exit 0.
- Payload, secret-slot, lean-binding (each with `--self-test`),
  test-support-placement and ci-wiring guards: exit 0.
- The `BlockEnvelope::bytes` doc-link fix came after that sweep. After it I
  re-ran `cargo fmt --check` and rustdoc `-D warnings` on `secretary-core`
  only; both exit 0.
- Not run: `conformance.py`, `spec_test_name_freshness.py`, the Swift/Kotlin
  conformance scripts (no Python, KAT, spec or FFI change).

**PR #800 review.** It found the moves verbatim and no allowlist row
added, widened or re-keyed. It corrected text only, in one commit:

- ROADMAP's entry claimed every `core/src/sync` production file was under
  500 lines. `state.rs` is 570 (#626). The entry now says three files.
- The `InvalidArgument` census went stale at #759, not #781, and #783 added
  the fourteenth producer. Fixed in ROADMAP, the allowlist comment and
  above.
- The allowlist's re-measure recipe returned 15, not 14: a `matches!`
  pattern arm sits on its own line at `prepare/new_block.rs:75`. The recipe
  now names it. The `InvalidArgument` row's reason text, which is not part
  of the key, now also names the `&str` hint and record-uuid producers.
- Stale pointers: `core/tests/sync_merge.rs`,
  `core/tests/sync_helpers/concurrent_blocks.rs` (wrong before this
  branch), `SyncRoundTripInstrumentedTest.kt`, and the two moved rows of
  the #513 census plan that the memory-hygiene memo points at.
- `ingest.rs`'s module doc now names `manifest_copies`, which took the file
  from 373 to 375 lines. `prepare.rs`'s module doc no longer reads as a
  full list of its submodules.
- Gates after the fix, by exit code: `cargo fmt --check`, rustdoc
  `-D warnings` and clippy `-D warnings` (workspace, `--tests`), and the
  payload guard with `--self-test`: all exit 0. No test was run locally;
  the change is comments and docs.

## (2) What is next

1. **Merge this PR.** Acceptance: all 25 required checks are green. Then
   comment on #777 and #784 that they are closed in code (#777 also covers
   `commit/write.rs`, noted there earlier).
2. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read
     error when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays (the 90-day
     sweep is covered by `trash_orphan_sweep.rs`).
3. **#728:** make the Swift/Kotlin conformance scripts survive the new
   `ld`. Acceptance: both `run_conformance.sh` scripts exit 0 on this Mac,
   or the issue records which linker flag or toolchain change is needed
   and whether CI's `macos-26` image is affected.
4. **Carried over:** #795, #796, #797, #799, #791, #792, #786, #787 part 1,
   #780, #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748,
   #738, #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- **`prepare.rs` is 483 lines, 17 under the threshold.** What is left is
  `prepare_merge` itself (about 335 lines) and its doc comment. The next
  change that grows it needs a real refactor of the per-block fold, not a
  verbatim move.
- **The four commits were not built one by one.** The gates ran on the
  whole branch. Each commit touches a separate module, so each should
  build alone, but I did not check that.
- **Filed: #799.** `cargo doc -p secretary-core --document-private-items`
  reports 20 warnings (13 unresolved links, 7 public-to-private), none in
  `core/src/sync`. The #92 gate documents public items only, so it never
  sees them.
- Carried over from #788: only a device concurrent with the canonical
  manifest finishes a trash the open excused; the excused block reads back
  as `CorruptVault` with no hint to sync (#796); no bridge-level test
  builds that folder (#795); conflict-copy discovery is not normative in
  `docs/` (#797).
- Carried over from #790: a very stale copy can wedge sync once its trashed
  file has been swept; the sweep window ignores the user's retention
  setting; the repair orchestration's sweep calls do not include the
  unreferenced-file sweep.
- Carried over: a concurrent restore is undone (it goes back to the trash);
  a live-won block whose edited file exists only as a conflict sibling is
  refused on every retry; #791 (three devices, VL-2); a restore made by an
  older client that renamed the file can still refuse for good; #786; v1
  keeps `block_version` values it does not understand; `UnknownValue` is
  not zeroize-typed.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # refactor/777-784-sync-splits, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head refactor/777-784-sync-splits --json number -q '.[0].number')"
cargo test --release --locked -p secretary-core --no-fail-fast --lib sync::
wc -l core/src/sync/prepare.rs core/src/sync/ingest.rs core/src/sync/commit/write.rs
```

If the PR has merged, switch to `main`, pull, delete the branch, then start
the next item.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
