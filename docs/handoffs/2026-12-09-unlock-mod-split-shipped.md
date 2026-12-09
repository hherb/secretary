# NEXT_SESSION.md: `unlock/mod.rs` split (#811)

Branch `fix/811-split-unlock-mod`, in the main checkout (no worktree), base
`cd50e4ab` (`main`, the #817 merge).

At session start #817 (#543) had already merged. Done at start: "closed in
code" comment on #543; local branch `fix/543-split-bundle` deleted.

## (1) What shipped

| SHA | What |
|---|---|
| `27a895f9` | #811: `unlock/mod.rs` (671 lines) split into four files, plus citation updates. |
| next commit | ROADMAP entry and this handoff. |

**#811.** No directory module was needed: `unlock/` already is one, so the
split adds sibling files.

| File | Lines | Holds |
|---|---|---|
| `unlock/mod.rs` | 184 | module doc (new "Layout" section), `pub mod` list, `UnlockError`, the AEAD-mapping note, `CreatedVault` / `UnlockedIdentity` + redacting `Debug`, `compose_aad`, `decrypt_bundle_to_identity`, `vault_toml_not_utf8` |
| `unlock/create.rs` | 199 | `create_vault`, `create_vault_unchecked` |
| `unlock/open.rs` | 145 | `open_with_password`, `open_with_recovery` |
| `unlock/create_tests.rs` | 172 | the 8 round-trip tests, still `unlock::create_tests::*` |

`create` and `open` are private modules re-exported with `pub use`, so every
`crate::unlock::*` path is unchanged. `UnlockError` stays in `mod.rs`
(the payload guard does not follow `pub use`, the #625 trap). No visibility
changed: the children reach the private `vault_toml_not_utf8` as
descendants.

Done as for the earlier splits: a scratchpad script (not committed) copied
line ranges of `git show HEAD:core/src/unlock/mod.rs`, asserting each
range's first and last line and that every unclaimed line is an import,
banner, blank or the test-module frame. Checked as a line multiset: the only
differences are `use`/`mod` lines, module docs, removed banners, four
rustfmt re-wraps in the dedented tests, and a 4-line test NOTE dropped
because it had become false ("Argon2idParams is visible via `super::*`
because mod.rs imports it"; mod.rs no longer does, so the tests import it).

Comment fix in the moved code: the AEAD-mapping note said "a `?` on an
aead::encrypt call inside this module", and the call sites are now in
`create.rs` / `open.rs` (plus `device.rs`, which was always true); it now
names them. The first rustdoc run red on the new Layout section linking two
`pub(crate)` helpers from public docs; they are code spans now.

Citations updated: memory-hygiene memo (#513 rows 2-4 and 9, the
`MaybeUninit` grep, now `grep -rn` over `core/src/unlock/`, three
`create_vault_unchecked` mentions, the #571 paragraph), side-channel memo
(three links; their line numbers were already stale before this split, now
`open.rs:53-60`, `open.rs:41`, `mod.rs:76-79`), `threat-model.md` (test
path) and `ffi/secretary-ffi-py/tests/test_smoke.py` (a comment).
Left: the memo's "Note on three SECURITY comments" (history: the comments
no longer exist), `scripts/payload_guard/discovery.py:633` (a docstring
example that is still true), plans, specs, handoffs and audits. README has
no file-level `unlock` pointer, so no change.

**Gates** (by exit code):

- Lib test-name set: 738 before and after, identical.
- `cargo test --release --workspace --no-fail-fast`: 2450 passed, 0 failed.
- `cargo clippy --release --workspace --tests -- -D warnings`;
  `cargo fmt --all --check`; both workspace rustdoc gates (public and
  `--document-private-items`), re-run after the doc-link fix.
- `uv run core/tests/python/conformance.py` (PASS); payload, secret-slot
  and test-support-placement guards (all OK).
- Not run: conformance KAT runners (no FFI change), mutation harness,
  differential replay (no codec change), ffi-py pytest (comment-only edit).

## (2) What is next

1. **Open and merge this PR.** Acceptance: all required checks green. Then
   comment "closed in code" on #811.
2. **Next split: #686 `vault/manifest/decode/tests.rs`** (now **1408**
   lines; the issue title says 1393). Test-only, so the acceptance is the
   test-name set diff plus every file under 500; group by what each test
   pins (duplicate-key, missing-field, non-canonical, sentinel, ...).
   Then #630 (`manifest/encode/tests.rs`, 620) and #813.
3. **#813 needs re-measuring before it is worked.** Files past 500 under
   `core/src` today: `manifest/decode/entries/tests.rs` 885,
   `canonical/value/tests.rs` 666, `manifest/decode/classify/tests.rs` 537,
   `crypto/kem.rs` 518, `vault/mod.rs` 502 (plus the two above). Check
   which five #813 names and file any that are untracked.
4. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read error
     when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays.
5. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- None new in code: production bodies are unchanged; golden vault,
  conformance and the create/open round-trip tests pass.
- `create_vault_unchecked` is secret-bearing; its body moved byte for byte
  (multiset check), so the memo's #513 rows still describe it, at the new
  path.
- Carried over: CodeQL alerts from the recent moves may re-report at new
  paths (triage is yours); #616's 0.20 s failure mode is unfixed; remote
  branch `origin/fix/802-dalek-curve25519-advisory` still exists;
  `scripts/ci_wiring/rules.py`'s two ruff findings (not a gate); the #728
  strip/`ld` root cause is upstream; `sync/prepare.rs` is 483 lines.

## (4) How to resume

```bash
cd /Users/hherb/src/secretary
pwd && git branch --show-current     # fix/811-split-unlock-mod, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/811-split-unlock-mod --json number -q '.[0].number')"
cargo test --release -p secretary-core --lib unlock::
uv run scripts/check-error-payload-hygiene.py
```

Once merged: `git switch main && git pull`, delete the branch, comment on
#811, then start #686.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
