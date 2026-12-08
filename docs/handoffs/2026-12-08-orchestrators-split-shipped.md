# NEXT_SESSION.md: `vault/orchestrators.rs` split (#809)

Branch `fix/809-split-orchestrators`, in the main checkout (no worktree),
base `40fbd4ef` (`main`, the #814 merge).

At session start #814 (#563) had already merged. Done at start: "closed in
code" comments on #563 and on #688 (its duplicate); local branch
`fix/563-split-block` deleted (the remote one was already gone).

## (1) What shipped

| SHA | What |
|---|---|
| `8a9c2c62` | #809: `vault/orchestrators.rs` (3011 lines) split into `vault/orchestrators/`, plus citation updates. |
| `ff068967` | ROADMAP entry and this handoff. |
| next commit | `/finalcheck` review fixes: comments only. These cover the `share.rs` "step 7 below" pointer, the `mod.rs`/`resign.rs`/`tests.rs` module docs, stale "§9 line 430" / "§4.2 line 205" / `card.rs::verify_self` citations, `conflict.rs`'s "private `tick_clock`", revoke's recipient lookup added to the side-channel memo, and the citations re-anchored after those edits moved lines. |

**#809.** Layout, by role:

| File | Lines | Holds |
|---|---|---|
| `orchestrators/mod.rs` | 144 | module doc (with a new "Layout" section), filenames and subdirectories (bar `TRASH_SUBDIR`, in `trash.rs`), `format_uuid_hyphenated`, re-exports |
| `orchestrators/create.rs` | 277 | `create_vault`, `ensure_empty_directory`, `build_owner_card_from_bundle` |
| `orchestrators/open.rs` | 283 | `Unlocker`, `OpenVault`, `unlock_vault_identity`, `open_vault`, `read_vault_manifest`, `read_vault_manifest_full` |
| `orchestrators/verify.rs` | 313 | `verify_block_fingerprints`, `read_verified_block_file` (now `pub(super)`), `read_and_verify_manifest`, `ensure_not_rollback` |
| `orchestrators/resign.rs` | 129 | `tick_clock`, `resign_and_write_manifest` |
| `orchestrators/save.rs` | 229 | `save_block` |
| `orchestrators/rekey/mod.rs` | 352 | `AuthorSigner`, `BlockRekey`, `rewrite_block_with_recipients` |
| `orchestrators/rekey/share.rs` | 290 | `share_block` |
| `orchestrators/rekey/revoke.rs` | 204 | `revoke_block_recipient` |
| `orchestrators/trash.rs` | 169 | `TRASH_SUBDIR`, `trash_block` |
| `orchestrators/contacts.rs` | 123 | `scan_verified_contact_cards`, `resolve_recipient_uuids` |
| `orchestrators/restore.rs` | 394 | `restore_block` |
| `orchestrators/tests.rs` | 252 | 7 tests: `format_uuid_hyphenated`, `verify_block_fingerprints`, device-secret open |
| `orchestrators/create/tests.rs` | 34 | 4 tests: `ensure_empty_directory` |

**One design choice:** `share.rs` and `revoke.rs` are CHILD modules of
`rekey/`, not siblings. A child module sees its parent's private items,
including private struct fields, so `AuthorSigner`, `BlockRekey` and
`rewrite_block_with_recipients` kept their old visibility. As siblings they
would have needed `pub(super)` on the two structs and on every field. The
only widening is `read_verified_block_file`, private to `pub(super)`
(visible inside `orchestrators/` only), because the re-key callers now sit
in a different file from it.

Done as for #556 / #563: a scratchpad script (not committed) copied line
ranges of `git show HEAD:core/src/vault/orchestrators.rs`, asserting every
range boundary (the assertions caught an off-by-one in the test ranges
before anything was written), and dedented the tests. Each child file
started from the old import block; `cargo fix` and four manual removals
trimmed it. Checked as a line multiset against the old file. The only
differences: `use`/`mod` lines, new module docs, removed section banners,
three rustfmt re-joins after the dedent, `pub(super)` on
`read_verified_block_file`, the removed `mod orchestrator_tests {` wrapper,
the module doc's two `VaultError` links (now `[..](super::VaultError)`,
since `mod.rs` no longer imports it), and the three `open.rs` doc links
below. One "below" did not survive: `share.rs`'s step-4 comment pointed at
"step 7 below", which lives in `rekey/mod.rs` (it was already wrong on
main, where the engine sat above `share_block`); the review fix names it.

**Rustdoc trap hit:** three links in `open.rs` (`manifest::decode_manifest_file`,
`decrypt_manifest_body`, `is_rollback`) relied on an import only the doc
text used; they now say `crate::vault::manifest::…`.

Citations updated, each re-checked against the line it now names:
CLAUDE.md (three: `open.rs::open_vault`, `verify.rs::read_verified_block_file`,
"the five writers in `orchestrators/`"), the payload-guard allowlist
(one data row, `create.rs:35,48`, and two comment blocks,
`restore.rs:241,251,282,290` and `mod.rs:133`), the memory-hygiene memo (rows 5 and 6; row 6 named
`share_block`, though the stack copy has lived in
`rewrite_block_with_recipients` since #377), the side-channel memo (§4's
three bullets; all four old line numbers were already stale and were
re-derived from the code the bullets describe), `TODO_FUZZ_FOLLOWUP.md` and
`tests/trash_restore.rs`. Bare `orchestrators.rs` prose in comments
(`repair/mod.rs`), history docs and security audits was left, as before.

**Gates** (by exit code):

- Lib test-name set: 738 before and after; the 11 orchestrator test names
  are identical, now under `vault::orchestrators::tests` and
  `vault::orchestrators::create::tests`.
- `cargo test --release --workspace --no-fail-fast`: 2449 passed, 1
  failed (same 2450 total as #556 / #563). The failure is
  `cli`'s `writing_a_file_surfaces_a_sync_candidate`, the flaky watcher
  test #616 tracks; it also failed once in 5 isolated runs on this branch,
  which touches nothing under `cli/`.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both rustdoc gates (public and
  `--document-private-items`).
- `uv run core/tests/python/conformance.py` (PASS); payload, secret-slot
  and test-support-placement guards (all OK).
- Not run: conformance KAT runners (no FFI change), mutation harness, the
  differential replay (no codec change).

README.md needed no change. ROADMAP has the entry.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #809.
2. **Next split: #810 `vault/conflict.rs`** (2114 lines). Needs a role
   design first. Same acceptance as #556/#563/#809: every file under 500,
   verbatim move checked as a line multiset, test-name set diffed, golden
   vault and conformance green, payload guard and both rustdoc gates run
   before committing. CLAUDE.md cites `core/src/vault/conflict.rs` as the
   merge layer and the payload allowlist cites `conflict.rs:69`
   (`ClockRelation`); update those if they move. Then #543
   `unlock/bundle.rs` (2065), #811 `unlock/mod.rs` (671), #686, #630, #813.
3. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
4. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- None new in code: production bodies are unchanged, and the golden-vault
  open tests and conformance both pass.
- `read_verified_block_file` widened from private to `pub(super)`. Nothing
  outside `vault::orchestrators` can reach it; CLAUDE.md's VL-2 rule
  ("every post-open block read/re-key must go through it") is unchanged.
- CodeQL alerts that sit in `orchestrators.rs` (for example any
  "hard-coded cryptographic value" on a stack buffer `fill_bytes` fills)
  will likely re-report at the new paths, as #320 did for `block/seal.rs`.
  Triage them after merge (a security decision, left to you).
- **#616 has a new comment.** The watcher test above failed in 0.20 s
  with `None`, not at its 2 s timeout. In `poll`, that means a filtered
  first event plus an empty drain, not the late watch registration #616
  assumes. The fix that suggests is looping `poll` until a deadline. Not
  done here (out of scope).
- Fixed in the review round: `core/src/vault/conflict.rs` called
  `tick_clock` "private" in two doc comments; it is `pub(crate)`.
- Carried over: the remote branch
  `origin/fix/802-dalek-curve25519-advisory` still exists;
  `scripts/ci_wiring/rules.py`'s two ruff findings (TRY004, I001; not a
  gate); the #728 strip/`ld` root cause is upstream and unreported;
  `sync/prepare.rs` is 483 lines.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/809-split-orchestrators, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/809-split-orchestrators --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib vault::orchestrators
uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#809, then start #810.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
