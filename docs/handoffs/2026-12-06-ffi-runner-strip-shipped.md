# NEXT_SESSION.md: the uniffi host runners work on Xcode 27.2 (#728)

Branch `fix/728-ffi-runner-strip`, in the main checkout (no worktree), base
`f8df6991` (`main`, the #800 merge for #777 / #784).

At session start #800 had merged. Its local branch was deleted, and #777 and
#784 got their "closed in code" comments.

## (1) What shipped

| SHA | What |
|---|---|
| `3c7c625a` | `[profile.ffi-runner]` in the root `Cargo.toml`; the four uniffi host runners build with it; the uniffi README's build steps. |
| `766289bd` | ROADMAP entry and this handoff. |
| next commit | PR #801 review fixes: doc wording only (Cargo's default strip, not rustc's; both CI jobs build cold; the uniffi README's `--release` claim). |

**The cause.** Cargo's release profile defaults to `strip = "debuginfo"`
(the workspace sets no `strip`). On Xcode 27.2 (`ld-27106.1`) `ld` and `dyld`
refuse the stripped cdylib: `xcrun dyld_info -platform
target/release/libsecretary_ffi_uniffi.dylib` prints "mis-aligned LINKEDIT
string pool". Reproduced on `main` this session.

**The fix.** `[profile.ffi-runner]` inherits `release` and sets
`strip = "none"`. Only `ffi/secretary-ffi-uniffi/tests/{swift,kotlin}/run.sh`
and `run_conformance.sh` use it (`cargo build` and the bindgen `cargo run`
both pass `--profile "$CARGO_PROFILE"`; the cdylib now lives in
`target/ffi-runner/`). Shipped release builds are unchanged. Unlike the
`CARGO_PROFILE_RELEASE_STRIP=none` workaround recorded on #728, a runner
does not rebuild `target/release`.

**CI was never affected**: the Swift job pins Xcode 26.5 on `macos-26`, and
the Kotlin job runs on Linux. The CI step commands did not change, so
`ci wiring` is untouched. The first CI run of both conformance jobs builds
the new profile cold (each used to reuse its cached `release` build); each
job's cap is 30 min.

**Gates** (by exit code):

- `swift/run_conformance.sh`: 38/38, exit 0. `kotlin/run_conformance.sh`:
  38/38, exit 0. Both smoke runners: exit 0.
- `xcrun dyld_info -platform target/ffi-runner/libsecretary_ffi_uniffi.dylib`:
  no LINKEDIT complaint.
- `shellcheck` on the four scripts, `cargo fmt --all --check`,
  `check-ci-wiring.py`, `check-test-support-placement.py`,
  `check-secret-slot-hygiene.sh`: exit 0.
- Not run: the cargo test sweep, clippy, rustdoc (no Rust source changed;
  a new profile does not change any existing profile's build).

The root README.md needed no change (it does not name the runners' build
path).

## (2) What is next

1. **Merge this PR.** Acceptance: all 25 required checks are green,
   including `swift conformance` and `kotlin conformance` on their cold
   builds. Then comment on #728 that it is closed in code.
2. **Manual GUI pass** (needs you at the devices; carried over unchanged):
   - Trash a block on A while B edits another block, and open B's app
     before syncing. The vault opens, the trashed block shows a read
     error when selected, and after A syncs it is trashed on both. (#788.)
   - Trash a block on A while B edits *that* block. It stays live, with
     both devices' edits.
   - Restore a block and edit it. The old `trash/` file stays (the 90-day
     sweep is covered by `trash_orphan_sweep.rs`).
3. **#626:** `core/src/sync/state.rs` is 570 lines. Acceptance: a verbatim
   move takes it under 500, the `secretary-core --lib` test-name set is
   unchanged, and the docs that cite moved line numbers are updated (grep
   `sync/state.rs:`).
4. **#799:** the 20 `--document-private-items` rustdoc warnings.
   Acceptance: `RUSTDOCFLAGS="-D warnings" cargo doc -p secretary-core
   --no-deps --document-private-items` exits 0; decide whether the #92 CI
   gate should run that form too.
5. **Carried over:** #795, #796, #797, #791, #792, #786, #787 part 1, #780,
   #782, #768-#771, #753-#756, #736, #734, #740-#742, #747 / #748, #738,
   #731, #649, #683, #677, #668 / #693, #699 / #701-#705, #763.

## (3) Open decisions and risks

- **The root cause is upstream and unreported.** Whether it is rustc's
  strip step or Apple's new `ld` that is wrong was not settled. If a later
  Xcode or Rust release fixes it, `ffi-runner` becomes unnecessary but
  harmless.
- **Release executables carry the same layout.** On this Mac `dyld_info`
  flags `target/release/secretary-sync` and `secretary-browser-host` too
  (not `secretary-desktop` or `libsecretary_ffi_py.dylib`), but
  `secretary-sync --help` launches and exits 0: only a dylib that `ld`
  links or `dlopen` loads is refused. A stricter future `dyld` could change
  that. The iOS / macOS apps link the static library; Android's `.so` is
  linked by the NDK, not Apple's `ld`. `ios/scripts/build-xcframework.sh`
  and `android/kit/build.gradle.kts` still build the stripped
  `target/release` host cdylib, but only pass it to `uniffi-bindgen
  --library`, which reads its metadata without linking or loading it; neither
  was run on Xcode 27.2 this session. Recorded on #728.
- **`prepare.rs` is 483 lines**, 17 under the threshold (carried over).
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
pwd && git branch --show-current     # fix/728-ffi-runner-strip, or main once merged
git fetch origin && git log --oneline HEAD..origin/main
gh pr checks "$(gh pr list --head fix/728-ffi-runner-strip --json number -q '.[0].number')"
bash ffi/secretary-ffi-uniffi/tests/swift/run_conformance.sh
bash ffi/secretary-ffi-uniffi/tests/kotlin/run_conformance.sh
```

If the PR has merged, switch to `main`, pull, delete the branch, then start
the next item.

## (5) Where this document lives

This file. `NEXT_SESSION.md` at the repo root is a symlink to it, retargeted
in the same commit that creates this file.
