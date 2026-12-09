# NEXT_SESSION.md: `unlock/bundle.rs` split (#543)

Branch `fix/543-split-bundle`, in the main checkout (no worktree), base
`387f4843` (`main`, the #816 merge).

At session start #816 (#810) had already merged. Done at start: "closed in
code" comment on #810; local branch `fix/810-split-conflict` deleted.

## (1) What shipped

| SHA | What |
|---|---|
| `68656e03` | #543: `unlock/bundle.rs` (2065 lines) split into `unlock/bundle/`, plus citation updates. |
| next commit | ROADMAP entry and this handoff. |

**#543.** Layout, by role:

| File | Lines | Holds |
|---|---|---|
| `bundle/mod.rs` | 291 | module doc (new "Layout" section), §14 constants, §5 `KEY_*` names, `BundleError`, `IdentityBundle` + redacting `Debug`, `generate` |
| `bundle/encode.rs` | 170 | `to_canonical_cbor`, `canonical_error_to_bundle_error`, `#[cfg(test)]` `canonical_key_cmp` |
| `bundle/decode.rs` | 268 | `from_canonical_cbor` |
| `bundle/take.rs` | 246 | `set_once`, `take_text`, `take_u64`, `take_uuid`, `take_fixed_bytes_into`, `take_sized_secret`, `take_sized_public` (all `pub(super)`) |
| `bundle/tests.rs` | 55 | `generate`, round-trip, byte-stability |
| `bundle/encode/tests.rs` | 189 | borrowing-mirror, no-wipe-on-encode, return type, error mapping |
| `bundle/take/tests.rs` | 204 | extractor and `set_once` tests |
| `bundle/decode/tests.rs` | 398 | rejection tests (missing, unknown, duplicate, wrong size, non-canonical) |
| `bundle/decode/tests/hygiene.rs` | 310 | wipe-count tests (`SecretEntries` drop, early returns, scratch buffer) |

**One design constraint:** `BundleError` stays declared in `mod.rs`, not
an `error.rs`, because `unlock/mod.rs:55` names it path-qualified
(`bundle::BundleError`) and the payload guard does not follow `pub use`
(the #625 trap). `IdentityBundle` stays there too, as in `identity/card/`.

Done as for #556 / #563 / #809 / #810: a scratchpad script (not committed)
copied line ranges of `git show HEAD:core/src/unlock/bundle.rs`, asserting
each range's first and last line and that every unclaimed line is an
import, banner, blank or test-module frame. Checked as a line multiset: the
only differences are `use`/`mod` lines, module docs, removed banners,
`pub(super)` on the seven helpers, five rustfmt re-wraps in dedented
tests, the `SecretBytes` struct-doc link and two test doc links made
explicit, and `canonical_key_cmp` called through `encode::`.

Comment fixes in the moved code: `card.rs::from_canonical_cbor` /
`card.rs::take_u64` now name `identity/card/decode.rs`; "card.rs's twin"
now `identity::card`'s; a test doc cited `bundle.rs:435`. The PR #817
review found five more that the split had made positional or stale: a
`grep` recipe naming the deleted `unlock/bundle.rs` (`decode/tests.rs`),
"the DECODE side below" (`encode.rs`, now `decode.rs`), "used here" on the
`KEY_*` constants (`mod.rs`), "the test module" for `canonical_key_cmp`'s
caller (`encode.rs`, now `decode/tests.rs`), and two pre-existing
references to a trailing wipe block `from_canonical_cbor` no longer has
(`decode.rs`, `decode/tests.rs`).

Citations updated: CLAUDE.md (`canonical_key_cmp`), `cbor/scratch.rs`,
`manifest/decode/mod.rs`, `manifest/token/tests/vocabulary.rs`, and the
memory-hygiene memo (Debug/struct links, the #513 rows 7/8/8a, the
`take_fixed_bytes_into` and `ZeroizingEntries` links, the
`SecretEntries`/`SecretValueTree` root table, the reproduction-grep
paragraph, the `generate` line numbers). While there, the memo's root table
had stale `record/decode.rs:37` / `block/plaintext.rs:140` (now 60 / 166)
and its "anchored grep returns exactly the four rows" claim missed
`vault/record_walk_tests.rs:74` (test-only, since #641); all re-measured.
The review round also corrected the bare-grep count (ten -> eleven rows;
the same test row), `canonical.rs:282`/`:296` -> `:283`/`:297`, gave
`manifest/decode/tests.rs` its line (`:100`), and repointed three memo
bullet headings still naming `unlock/bundle.rs`.
Left: `canonical/size.rs`'s and `manifest/decode/mod.rs`'s historical
`bundle.rs` mentions, plans, specs, handoffs and audits. README has no
file-level bundle pointer, so no change.

**Gates** (by exit code):

- Lib test-name set: 738 before and after; the 38 bundle test names are
  identical, now under `unlock::bundle::{tests,encode::tests,take::tests,
  decode::tests,decode::tests::hygiene}`.
- `cargo test --release --workspace --no-fail-fast`: 2450 passed, 0 failed.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates (public and
  `--document-private-items`).
- `uv run core/tests/python/conformance.py` (PASS); payload, secret-slot
  and test-support-placement guards (all OK).
- Not run: conformance KAT runners (no FFI change), mutation harness,
  differential replay (no codec change).

## (2) What is next

1. **Open and merge this PR.** Acceptance: all required checks green. Then
   comment "closed in code" on #543 (its title still says 986 lines).
2. **Next split: #811 `unlock/mod.rs`** (671 lines). Needs a role design
   first. Same acceptance as #543: every file under 500, verbatim move
   checked as a line multiset, test-name set diffed, conformance green,
   payload guard and both rustdoc gates before committing. It holds
   `UnlockError` (check for path-qualified references before moving it)
   and `create_vault_unchecked` (secret-bearing: re-check the memory-hygiene
   memo's rows that cite `unlock/mod.rs`). Then #686, #630, #813.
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

- None new in code: production bodies are unchanged; golden vault,
  conformance and the bundle round-trip tests pass.
- Visibility: the seven `take.rs` helpers went from file-private to
  `pub(super)` (visible inside `unlock::bundle` only). `canonical_key_cmp`
  stays `pub(super)`, which now means `bundle` rather than `unlock`
  (narrower; it had no caller outside the bundle tests).
- Carried over: CodeQL alerts from the recent moves may re-report at new
  paths (triage is yours); #616's 0.20 s failure mode is unfixed; remote
  branch `origin/fix/802-dalek-curve25519-advisory` still exists;
  `scripts/ci_wiring/rules.py`'s two ruff findings (not a gate); the #728
  strip/`ld` root cause is upstream; `sync/prepare.rs` is 483 lines.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/543-split-bundle, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/543-split-bundle --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib unlock::bundle
uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#543, then start #811.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
