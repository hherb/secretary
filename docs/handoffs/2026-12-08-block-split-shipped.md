# NEXT_SESSION.md: `vault/block.rs` split (#563)

Branch `fix/563-split-block`, in the main checkout (no worktree), base
`5a731fb2` (`main`, the #812 merge).

At session start #812 (#556) had merged. Done at start: "closed in code"
comment on #556, local branch `fix/556-split-record` deleted (the remote one
was already gone).

## (1) What shipped

| SHA | What |
|---|---|
| `58b1ee69` | #563: `vault/block.rs` (3342 lines) split into `vault/block/`, plus citation updates. |
| next commit | ROADMAP entry and this handoff. |

**#563.** Layout, by role:

| File | Lines | Holds |
|---|---|---|
| `block/mod.rs` | 361 | module doc (with a new "Layout" section), constants, `KEY_*`, the in-memory types, the size assertions, re-exports |
| `block/error.rs` | 387 | `BlockError`, `From<CanonicalError>` |
| `block/header.rs` | 361 | §6.1 header and §6.2 recipient table codecs; `read_u16_be` / `read_u32_be` / `read_u64_be` / `read_array` (all but `read_u64_be` now `pub(super)`; `file.rs` uses those three) |
| `block/plaintext.rs` | 390 | §6.3 `encode_plaintext` / `decode_plaintext` and their private helpers |
| `block/file.rs` | 200 | AEAD body section, signature suffix, `encode_block_file` / `decode_block_file` |
| `block/seal.rs` | 340 | `verify_block_signature`, `encrypt_block`, `decrypt_block`, `build_body_aad`, `signed_message_bytes` |
| `block/error/tests.rs` | 38 | 2 tests: `From<CanonicalError>` mapping |
| `block/header/tests.rs` | 93 | 1 test: header and plaintext round-trip smoke |
| `block/seal/tests.rs` | 374 | 3 tests: whole-file round-trip, two `decrypt_block` rejections |
| `block/plaintext/tests.rs` | 356 | 4 tests: the retained #547 round-trip oracle, the #558/#565 wrapped-bytes check, #586 duplicate-key pair |
| `block/plaintext/tests/decode.rs` | 392 | 4 tests: nested non-canonical record, duplicate-key index, the two wipe checks |
| `block/plaintext/tests/well_formed.rs` | 84 | 4 tests: the #666 walk-first tests |

`verify_block_signature` moved from the "Full BlockFile" section to
`seal.rs`, beside the `signed_message_bytes` it calls, so no sibling had to
see that helper.

Done the same way as #556: a scratchpad script (not committed) copied line
ranges of `git show HEAD:core/src/vault/block.rs`, asserting every range
boundary, and dedented the tests. Checked as a line multiset against the old
file. The only differences: `use`/`mod` lines, new module-doc headers,
removed section banners, rustfmt re-joins after the dedent, `pub(super)` on
three of the four readers, and comments whose referent moved:
`plaintext.rs` (three "the `From<CanonicalError>` impl above" now say "in
`error.rs`"; "the test module below" now says `plaintext/tests.rs`),
`error.rs` ("in this file" became "in this module"; "impl above" became
"below", which it already was in the old file), and the old test module's
two commented `use` lines, which moved into `plaintext/tests.rs` with the
oracle they describe.

**Rustdoc traps hit (both gates caught them):** `[`super::record::…`]` in a
child file resolves against `block`, not `vault`, so those links became
`crate::vault::record::…`; and two links in `mod.rs` lost the names their
removed imports provided (`record::RECORD_UUID_LEN`, `SigRole::Block`). The
`fn@`/module ambiguity from #556 did not arise: no new module shares a name
with a function.

Citations updated (path or line, not bare prose shorthand): `scratch.rs`,
`identity/card/encode.rs`, `tests/vault.rs` (3), `tests/vault_e2e.rs` (5
stale line numbers, now naming `encode_header` / `decode_header`),
`conformance_lib/wire/{envelope_rules,envelopes,golden_vault_verify}.py`
(the last two cited lines that were already wrong before the split), the
payload guard's `discovery.py` docstring, the memory-hygiene memo (four:
two audit-table rows, the decode-root row, the doc-mention census) and the
side-channel memo (three links). Bare `block.rs` in comments, CLAUDE.md
prose and history docs was left, as #556 did for `record.rs`.

**Gates** (by exit code):

- Lib test-name set: 738 before and after; the 18 block test names are
  identical (diffed), now under six `vault::block::…::tests` paths.
- `cargo test --release --workspace --no-fail-fast`: 2450 passed, 0 failed
  (same total as #556). Only comments changed after this run, and clippy
  and both rustdoc gates were rerun after those.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both rustdoc gates (public and
  `--document-private-items`).
- `uv run core/tests/python/conformance.py` (PASS); payload, secret-slot and
  test-support-placement guards.
- `spec_test_name_freshness.py` exits 1 with 102 unresolved, the same count
  as before (pre-existing, #607 / #642, not in CI).
- Not run: conformance KAT runners (no FFI change), mutation harness, the
  differential replay (no codec change).

README.md needed no change. ROADMAP has the entry.

**Filed:** #813, five core files over 500 lines that no issue tracked
(`manifest/decode/entries/tests.rs` 885, `canonical/value/tests.rs` 666,
`manifest/decode/classify/tests.rs` 537, `crypto/kem.rs` 518,
`vault/mod.rs` 502).

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #563 **and on #688**, which is a duplicate of #563
   (also `block.rs`, filed later at 3320 lines).
2. **Next split: #809 `vault/orchestrators.rs`** (3011 lines), the largest
   left. Needs a role design first. Same acceptance as #556/#563: every file
   under 500, verbatim move checked as a line multiset, test-name set
   diffed, golden vault and conformance green, payload guard and both
   rustdoc gates run before committing. CLAUDE.md cites
   `orchestrators.rs::read_verified_block_file` and `orchestrators.rs::open_vault`
   by name; update those if the functions move.
   Then #810 `vault/conflict.rs` (2114), #543 `unlock/bundle.rs` (2065),
   #811 `unlock/mod.rs` (671), #686, #630, #813.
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

- None new in code: production bodies are unchanged, and the #547 oracle
  test (`block_encode_matches_the_round_trip_path_byte_for_byte`) and the
  golden vault both pass.
- Three read helpers widened from private to `pub(super)` (visible inside
  `block/` only); `read_u64_be` stays private, since only `header.rs` calls it. No caller outside `block/` can reach them.
- The remote branch `origin/fix/802-dalek-curve25519-advisory` still
  exists; `git push origin --delete fix/802-dalek-curve25519-advisory` if
  wanted.
- Carried over: `scripts/ci_wiring/rules.py`'s two pre-existing ruff
  findings (TRY004, I001; not a gate, not defects); the #728 strip/`ld`
  root cause is upstream and unreported; `sync/prepare.rs` is 483 lines.

- **CodeQL alert #320 moves with the code.** The `CodeQL` check (not a
  required context) is red on this PR with one "Hard-coded cryptographic
  value" alert at `block/seal.rs:138`, the `[0u8; BLOCK_CONTENT_KEY_LEN]`
  buffer that `rng.fill_bytes` fills on the next line. It is alert #320,
  open on `main` since 2026-09-09 at the old `block.rs:1816`, re-reported at
  the new path. Not changed in code: the site is provably adjacent, and
  CLAUDE.md says not to convert those to `Sensitive::build`. After merge,
  #320 will likely close as fixed and a new alert open at `seal.rs:138`;
  triage or dismiss it then (a security decision, left to you).

## (3a) PR #814 review round

Two reviewers (verbatim move; comment accuracy) found no code change beyond
the claimed categories. Fixed: a stale `block.rs:1008` citation in
`plaintext/tests/decode.rs` (wrong even before the split), the code-span
`super::record::encode` in `error.rs` (now `crate::vault::record::encode`),
a stray blank line in `mod.rs`'s module doc, `read_u64_be` back to private,
"readers the other wire decoders share" now "three of them shared with
`file.rs`", three "in the test module" pointers now naming
`plaintext/tests/decode.rs`, `plaintext/tests.rs`'s module doc listing all
four of its tests, and the over-long comment lines this PR's edits left
(reflowed). The memory-hygiene memo's `block/plaintext.rs:139` became `:140`,
since the pointer edits moved `decode_plaintext` down a line. The
side-channel memo's two `seal.rs#L...` lines stay long: each is one
markdown link.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/563-split-block, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/563-split-block --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib vault::block
uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#563 and #688, then start #809.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
