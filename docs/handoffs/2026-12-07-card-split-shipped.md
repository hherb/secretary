# NEXT_SESSION.md: `identity/card.rs` split (#625)

Branch `fix/625-split-card`, in the main checkout (no worktree), base
`65c6be68` (`main`, the #807 merge).

At session start #805 (#603) and #807 (#806) had both merged. Done at start:
"closed in code" comments on #603 and #806, both local branches deleted, and
the Dependabot alerts checked: only #1 (glib, #218, accepted) is open.

**`main`'s `NEXT_SESSION.md` was broken.** The #807 merge's conflict
resolution wrote both handoff paths into the symlink as two lines, so it
pointed at no file. `7210e676` on this branch repairs it, and this handoff's
commit retargets it again. Until this PR merges, `main`'s symlink is still
broken: read this file by path (`docs/handoffs/2026-12-07-card-split-shipped.md`).
When resolving a symlink conflict in the GitHub UI, keep exactly one line.

## (1) What shipped

| SHA | What |
|---|---|
| `65c6be68` | (merged, PR #807) #806: cross-spawn 7.1.2 and minimatch 11.0.10 in both pnpm lockfiles. |
| `7210e676` | Repair the `NEXT_SESSION.md` symlink. |
| `e98d08d2` | #625: `identity/card.rs` (1588 lines) split into `identity/card/`. |
| next commit | ROADMAP entry and this handoff. |

**#625.** Layout, by role:

| File | Lines | Holds |
|---|---|---|
| `card/mod.rs` | 418 | module doc, constants, `CardError`, `ContactCard`, `sign`, `verify_self`, `validate_invariants`, `canonical_error_to_card_error`, `From<CanonicalError>` |
| `card/encode.rs` | 158 | `signed_bytes`, `to_canonical_cbor`, `pk_bundle_bytes`, `push_pre_sig_entries`, `encode_map` |
| `card/decode.rs` | 252 | `from_canonical_cbor`, `set_once`, `take_*` |
| `card/decode/tests.rs` | 418 | 10 decode tests |
| `card/encode/tests.rs` | 285 | 10 encode tests (byte pins, byte-identity oracles, display-name cap on encode) |
| `card/tests.rs` | 62 | 3 `CanonicalError` mapping tests |
| `card/test_support.rs` | 30 | `fixture_card` (`#[cfg(test)]`) |

The move was done by a script reading line ranges of the old file (in the
session scratchpad, not committed). Checked as a line multiset against
`git show 65c6be68:core/src/identity/card.rs`. The only differences: `use`
and `mod` lines, module-doc headers, removed section banners, three lines
rustfmt re-joined after the dedent, one doc link given an explicit target
(`SigRole::Card`, whose import is in `mod.rs`), and `pub(super)` on
`encode_map`, `push_pre_sig_entries` and `fixture_card` so the sibling
modules' tests reach them.

**Deviation from the issue:** it proposed `CardError` in `error.rs`. Tried
and measured: the payload guard then failed on `vault/mod.rs:156` (the
`#[error]` line it reports for the `Card(#[from]
crate::identity::card::CardError)` variant at 157), because it credits a
path-qualified payload only when the enum is declared at that module path
and does not follow `pub use`. So `CardError` and its mapping stay in
`mod.rs`. Fail-closed, so not a guard bug; not filed. Same trap for #556 and
#563 if a path-qualified error moves (their `vault/mod.rs` uses are bare
`RecordError` / `BlockError`, which the guard matches by name tree-wide).

Doc citations updated where they name the file or a line: `dedupe.rs`,
`scratch.rs`, `docs/threat-model.md`, the memory-hygiene memo (two),
`conformance_lib` `canonical.py` (stale `card.rs:228-249`), `codec/card.py`,
`wire/card.py`, `sections/value_type_discipline.py`. Prose shorthand like
`card.rs::from_canonical_cbor` (about 45 sites in live files: 18 in
`conformance_lib`, 7 in the memo, 6 in `core/tests`, 5 in CLAUDE.md, 4 each
in ROADMAP and `unlock/bundle.rs`) was left; it still names the module. The
PR #808 review fixed two missed full-path citations
(`vault/rule_tokens/mod.rs`, the memo's `encode_map` row) and three stale
"below"/"this module" cross-references in the moved files.

**Gates** (by exit code):

- Lib test-name set: 738 before and after. 20 card tests moved to
  `identity::card::{decode,encode}::tests::*`; the 3 mapping tests keep
  `identity::card::tests::*`. Normalised `diff` empty.
- `cargo test --release --workspace --no-fail-fast`: 2450 passed, 0 failed,
  including `golden_vault_001_pinned`, `pk_bundle_bytes_is_byte_pinned` and
  the three `*_is_byte_identical_to_the_previous_encoder` tests.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both rustdoc gates (public and
  `--document-private-items`).
- `uv run core/tests/python/conformance.py` (PASS); payload, secret-slot and
  test-support-placement guards.
- `spec_test_name_freshness.py` exits 1 with 102 unresolved, byte-identical
  output on `HEAD` before the change (pre-existing, #607 / #642, not in CI).
- Not run: conformance KAT runners (no FFI change), mutation harness.

README.md needed no change. ROADMAP has the entry.

## (2) What is next

1. **Merge this PR.** Acceptance: all required checks green, and
   `ls -la NEXT_SESSION.md` on `main` shows one target that `head -1` can
   read. Then comment "closed in code" on #625.
2. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
3. **#556 `vault/record.rs` (3059, tests from line 1118) and #563
   `vault/block.rs` (3342, tests from 2021).** Production parts are 1117 and
   2020 lines, so each needs a role design before moving (read the file,
   group items, check the issue's proposal). Same acceptance as #625:
   every file under 500, verbatim move checked as a line multiset, test-name
   set diffed, golden vault and conformance green, payload guard run before
   committing. Untracked but over 500: `vault/orchestrators.rs` 3011,
   `vault/conflict.rs` 2114, `unlock/bundle.rs` 2065, `unlock/mod.rs` 671
   (check for an issue before filing).
4. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- None new in code: production bodies are unchanged and the signed byte
  form is pinned by tests that passed.
- The remote branch `origin/fix/802-dalek-curve25519-advisory` still
  exists; `git push origin --delete fix/802-dalek-curve25519-advisory` if
  wanted.
- Carried over: `scripts/ci_wiring/rules.py`'s two pre-existing ruff
  findings (TRY004, I001; not a gate, not defects); the #728 strip/`ld`
  root cause is upstream and unreported; `sync/prepare.rs` is 483 lines.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/625-split-card, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/625-split-card --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib identity::card::
uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, then pick
#556 or #563.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
