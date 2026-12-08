# NEXT_SESSION.md: `vault/record.rs` split (#556)

Branch `fix/556-split-record`, in the main checkout (no worktree), base
`049218fc` (`main`, the #808 merge).

At session start #808 (#625) had merged. Done at start: "closed in code"
comment on #625, local branch `fix/625-split-card` deleted (the remote one
was already gone).

## (1) What shipped

| SHA | What |
|---|---|
| `73b2d7f1` | #556: `vault/record.rs` (3059 lines) split into `vault/record/`. |
| next commit | ROADMAP entry and this handoff. |

**#556.** Layout, by role:

| File | Lines | Holds |
|---|---|---|
| `record/mod.rs` | 373 | module doc, `KEY_*` constants, `RECORD_UUID_LEN`, `UnknownValue`, `RecordFieldValue`, `RecordField`, `Record`, re-exports |
| `record/error.rs` | 205 | `RecordError`, `From<CanonicalError>` |
| `record/encode.rs` | 149 | `encode`, `record_to_canonical`, `field_to_canonical` |
| `record/decode.rs` | 436 | `decode`, `decode_value`, `parse_record_map`, `parse_field_map`, `take_*` |
| `record/test_support/mod.rs` | 274 | construction and raw-CBOR helpers, the retained #547 owned-encoder oracle (`#[cfg(test)]`) |
| `record/test_support/random.rs` | 229 | `TombstoneState`, `random_record` (re-exported for `block.rs`'s tests) |
| `record/encode/tests.rs` | 108 | 3 tests: oracle byte-identity, #586 duplicate-key pair |
| `record/decode/tests.rs` | 328 | 14 tests: absent-vs-default, schema rejections |
| `record/decode/tests/canonical.rs` | 359 | 10 tests: strict canonical-input rejection, decode wipes |
| `record/tests.rs` | 351 | 14 tests: round-trip, `UnknownValue` API, error mapping |
| `record/tests/forward_compat.rs` | 313 | 5 tests: §6.3.2 |

Done the same way as #625: a script in the session scratchpad (not
committed) copied line ranges of `git show 049218fc:core/src/vault/record.rs`,
asserting every boundary line. Checked as a line multiset against that
file. The only differences: `use` and `mod` lines, module-doc headers,
removed section banners, rustfmt re-joins after the dedent, `pub(super)` on
the shared test helpers and `ZERO_DEVICE_UUID`, the re-export path
(`tests::` became `test_support::`) and its comment, and doc links.

**Unlike #625, `RecordError` went to its own `error.rs`.** Every payload
elsewhere names it bare (`Record(#[from] RecordError)` and similar), which
the payload guard matches by name tree-wide; the guard is green.

**Rustdoc traps hit (both gates caught them):** `encode` and `decode` are
now each a function and a module, so `[`encode`]` is ambiguous under
`--document-private-items`; the links use `fn@encode` / `fn@decode`. Four
other links needed explicit targets because their items moved files. Expect
the same for #563 if `block.rs` gets `encode`/`decode` submodules next to
same-named functions.

Citations updated: CLAUDE.md (one path), the memory-hygiene memo (five:
the decode-root table row, the doc-mention census, the `UnknownValue(v.clone())`
sites, the `RecordFieldValue` link, the encode-path link; its as-of-writing
"(2)" count was left), `scratch.rs`, `block.rs:3148`, `sync/draft.rs`,
`conformance_lib/sections/record_canonicality.py`. "Above"/"below"
pointers that crossed a file boundary now name the file. Prose shorthand
`record.rs` in comments, historical plans/specs and handoffs was left.

**PR review fixes (finalcheck), comments and docs only:**

- `rule_tokens/mod.rs` no longer calls `record.rs` "over 3,000 lines".
- The `items_after_test_module` reason for the re-export's placement in
  `record/mod.rs` is gone. The lint fires only on an inline test module,
  measured on a throwaway crate.
- Pointers that lost their referent in the move are fixed:
  - `error.rs`: `manifest/decode/tests.rs`, and `manifest.rs`'s function
    is now in `manifest/decode/extract.rs`
  - `test_support/mod.rs`, `random.rs`, `decode.rs:96`
- The memo citation is now `record/mod.rs:223-229` (it was one line off),
  and its encode-path claim is marked historical.
- The payload guard N12 label now cites `vault/record/error.rs:57`.
- Over-wide edited lines are reflowed.

**Gates** (by exit code):

- Lib test-name set: 738 before and after; the 46 record test names are
  identical (diffed), now under five `vault::record::…::tests` paths.
- `cargo test --release --workspace --no-fail-fast`: 2450 passed, 0 failed
  (same total as #625). Only doc comments changed after this run.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both rustdoc gates (public and
  `--document-private-items`), rerun after the link fixes.
- `uv run core/tests/python/conformance.py` (PASS); payload, secret-slot and
  test-support-placement guards.
- `spec_test_name_freshness.py` exits 1 with 102 unresolved, the same count
  as before (pre-existing, #607 / #642, not in CI).
- Not run: conformance KAT runners (no FFI change), mutation harness.

README.md needed no change. ROADMAP has the entry.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green. Then comment
   "closed in code" on #556.
2. **#563 `vault/block.rs`** (3342 lines; tests from line 2021, so 2020
   lines of production). Needs a role design first: the issue suggests the
   §6.1/§6.2 header and recipient-table codec, the §6.3 plaintext codec,
   the AEAD seal/open wiring, and the tests. Same acceptance as #556: every
   file under 500, verbatim move checked as a line multiset, test-name set
   diffed, golden vault and conformance green, payload guard and both
   rustdoc gates run before committing. `block.rs` cites
   `record::random_record` and `record::TombstoneState`, which still
   resolve through the `record` re-export.
3. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
4. **Other files over 500, now all tracked:** `vault/orchestrators.rs`
   (#809), `vault/conflict.rs` (#810), `unlock/mod.rs` (#811), all filed
   this session; `unlock/bundle.rs` is #543.
5. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- None new in code: production bodies are unchanged, and the #547 oracle
  test (`record_to_canonical_matches_the_owned_encoder_byte_for_byte`) and
  the golden vault both pass.
- The remote branch `origin/fix/802-dalek-curve25519-advisory` still
  exists; `git push origin --delete fix/802-dalek-curve25519-advisory` if
  wanted.
- Carried over: `scripts/ci_wiring/rules.py`'s two pre-existing ruff
  findings (TRY004, I001; not a gate, not defects); the #728 strip/`ld`
  root cause is upstream and unreported; `sync/prepare.rs` is 483 lines.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/556-split-record, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/556-split-record --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib vault::record
uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, then start
#563.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
