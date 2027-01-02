# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this project is

**Secretary** is a multi-platform, client-only secrets manager. The Rust cryptographic core and on-disk vault format (**Sub-project A**) are feature-complete and frozen for v1, and all three downstream phases are substantially built on top of it: **Sub-project B** (FFI bindings — the `secretary-ffi-bridge` crate projected onto PyO3 + uniffi) is complete through B.6 v2 and beyond (device-slot ops, record-edit + block-CRUD primitives, sync surface); **Sub-project C** (sync orchestration) is complete through C.4; and **Sub-project D** (platform UIs) ships working apps — a Tauri 2 desktop client (`desktop/`), a native SwiftUI iOS app (`ios/`), and a native Jetpack Compose Android app (`android/`). See [README.md](README.md) "Project status" and [ROADMAP.md](ROADMAP.md) for the authoritative per-slice state. The Rust core remains the single source of truth for everything security-relevant; the platform code consumes it, never reimplements it.

The cryptographic design and on-disk format are **frozen for v1** because vaults written today must remain readable by clients written decades from now. Treat anything in `docs/crypto-design.md`, `docs/vault-format.md`, and `docs/threat-model.md` as the source of truth — the Rust code implements those, not the other way around.

## Layout

```
core/                Rust crate `secretary-core` — the security-critical source of truth
core/src/{crypto,identity,unlock,vault}/   — module per spec section
core/src/vault/manifest/                   — DIRECTORY module (#564), not manifest.rs; 47 files:
                                             16 production + 9 sibling `tests.rs` + the 20 in
                                             the five test DIRECTORIES (`token/tests/` 3,
                                             `decode/tests/` 6, `encode/tests/` 5,
                                             `decode/entries/tests/` 4, `decode/classify/tests/`
                                             2; #645, #686, #630, #813) + the 2 non-`tests.rs`
                                             files under `test_support/` (`mod.rs`,
                                             `surgery.rs`). `ls test_support` shows THREE — its
                                             own `surgery/tests.rs` is counted in the 9, not
                                             here. Said 30 while the tree held 32, then 34 while
                                             it held 39 (#686 never re-measured), then 43 until
                                             #813 split two sibling `tests.rs`. RE-MEASURE,
                                             every term:
                                             `find core/src/vault/manifest -name '*.rs' | wc -l`
core/tests/          — integration tests; tests/data/ holds KATs and fuzz regressions
core/tests/fast_vault/mod.rs               — THE fast-KDF test-vault builder (#824): `fast_kdf` /
                                             `write_fast_vault` / `make_fast_vault`, pulled in with
                                             `mod fast_vault;`. Never hand-roll another. It also holds
                                             the shared `make_signed_card` / `mint_external_card` /
                                             `make_simple_plaintext` (#953); import core's
                                             `vault::format_uuid_hyphenated`. Its RNG draw
                                             order decides the bytes `revoke_kat.rs`'s `#[ignore]`d
                                             generator writes, and no always-on test replays it:
                                             after touching a draw, re-run that generator and
                                             require `core/tests/data/revoke_kat/` unchanged.
core/tests/python/conformance.py           — clean-room verifier ENTRYPOINT (156 lines; the PEP
                                             723 header is the sole dependency declaration).
                                             `conformance.py:NNN` citations predating #593 are
                                             stale — the verifier is now an 87-file package.
                                             RE-MEASURE: `find core/tests/python/conformance_lib
                                             -name '*.py' | wc -l` — this line said 62 while the
                                             paragraph below said 65 for a whole slice, and said
                                             78 through #641/#691's own merge until re-measured
                                             here (that branch added `codec/card_rules.py` and
                                             `sections/rule_token_seeds_ordering.py`, 78 -> 80;
                                             the PR #720 review split out
                                             `sections/rule_token_seed_classes.py`, 80 -> 81;
                                             #725 split out `codec/manifest_shape.py`,
                                             81 -> 82; #553 added
                                             `sections/device_kek_kat.py`, 82 -> 83; #682
                                             added `sections/section_guard.py`, 83 -> 84;
                                             #683 split Section VT into three more
                                             `sections/value_type_*.py` modules, 84 -> 87).
core/tests/python/conformance_lib/         — DIRECTORY module (#593), the verifier itself: no
                                             dependency on `secretary-core`; proves the spec is
                                             implementable from `docs/` alone. `wire/` parses to
                                             INSPECT, `codec/` parses to RE-EMIT byte-identically,
                                             `merge/` is §11 CRDT, `sections/` holds the replay
                                             drivers and the registry `main()` iterates
core/fuzz/           — `cargo-fuzz` harness, EXCLUDED from the workspace; nightly toolchain
docs/                — normative specs (see "Spec is normative" below)
docs/adr/            — architecture decision records, numbered 0001..0011
docs/manual/         — informal companions: user-guide/ (end users), primer/ (crypto primer),
                       contributors/ (audit memos + wire contracts); docs/handoffs/ holds per-session handoffs
cli/                 — crate `secretary-cli`, binary `secretary-sync`: the headless sync CLI (C.2; `once` / `run`)
browser/             — D.4 browser autofill: `secretary-browser-host` native-messaging host + MV3 extension
ffi/secretary-ffi-bridge                        — the single source of FFI code truth (pure-safe Rust)
ffi/secretary-ffi-py, ffi/secretary-ffi-uniffi  — PyO3 / uniffi (Swift + Kotlin) binding crates over the bridge
desktop/             — Tauri 2 desktop client (Rust backend + Svelte/TypeScript frontend)
ios/                 — native SwiftUI iOS app + native macOS app (SecretaryMacApp, D.5) + Swift packages (SecretaryKit / SecretaryVaultAccess / SecretaryDeviceUnlock)
android/             — native Jetpack Compose app + Gradle modules (:app, :kit, :vault-access, :sync-ui, :browse-ui)
test-utils/          — dev-only crate `secretary-test-utils`: THE canonical `copy_dir_recursive` /
                       `copy_dir_to_tempdir` / `core_test_data_dir` / `golden_vault_001_password` (#90) —
                       consume via [dev-dependencies], never hand-roll another fixture-copy walker,
                       never make it a runtime dep
```

## Working directory discipline

Sessions in this repo routinely span multiple `git worktree` checkouts (see [.worktrees/](.worktrees/)) and parallel Claude windows can switch branches under each other. Before running any path-sensitive command (`cargo`, `git push`, `git commit`, `uv run`, fuzz invocations), verify where you are:

```bash
pwd && git branch --show-current && git worktree list
```

- **Shell state does not persist between Bash tool calls.** `cd foo` followed by a separate `cargo test` call runs `cargo test` in the *previous* directory. Either chain in one call (`cd core/fuzz && cargo fuzz run vault_toml`) or use absolute paths.
- **Never run `cargo` / `git push` from the main repo when the work is in a worktree.** A pushed commit on the wrong branch is recoverable but wastes a cycle; an overwritten unstaged edit (parallel session switched branches) needs `git reflog` recovery.
- **If `git status` shows unexpected state** (unfamiliar branch, untracked files you didn't create, missing edits you remember making), stop and investigate before any destructive op — it's almost always a parallel-session collision, not a bug.

## Commands

The workspace uses **stable Rust** ([rust-toolchain.toml](rust-toolchain.toml)). Only `core/fuzz/` uses nightly (separate `rust-toolchain.toml` inside that directory).

```bash
# Build / test the whole workspace (always --release; the crypto crates are slow in debug)
cargo test --release --workspace

# Run one integration test file
cargo test --release --workspace --test fuzz_regressions
cargo test --release --workspace --test conflict

# Cross-language differential replay (requires `uv`; opt-in via Cargo feature).
# CI runs the narrow form below as a step in `rust-test` (#647).
cargo test --release --locked -p secretary-core \
  --features differential-replay --test differential_replay

# It also replays the gitignored runtime corpus `core/fuzz/corpus/<target>/`
# on a checkout that has fuzzed, and since #655 that is SECONDS: one
# `conformance.py --diff-replay-serve` worker answers every input, where the
# harness used to spawn `uv run` per input. Measured 2026-09-13: 74,973 inputs
# in 27.48 s, all agreeing (it was ~3.3 h of apparent hang at ~0.16 s a
# spawn); the 50 committed inputs alone in 1.42 s, down from 12.79 s. Each
# target prints start / every-10 s / finish lines to the process's stderr,
# which libtest does not capture, so they show WITHOUT `--nocapture`. The old
# advice to move `core/fuzz/corpus` aside is retired.
#
# The per-input guarantees the spawn gave are kept per input, in
# `differential_replay_helpers/python_worker.rs`: a 60 s wait, then the
# worker's whole PROCESS GROUP killed (`uv run` forks Python, so killing `uv`
# alone orphans it); a response must echo the path it answers; any transport
# failure retires the worker.
#
# TRAP: that kill is kill(2) through `rustix`, and it must NEVER go back to
# `Command::new("kill")`. procps-ng 4.0.4's `kill -KILL -<pgid>` (Ubuntu 24.04,
# CI's image) parses `-<pgid>` as an unknown option and signals `'0' - optopt`,
# i.e. pid -1: SIGKILL to every process the user owns. The first version of the
# worker did exactly that on PR #662's CI run. The symptom was NOT a failed
# test: the runner died, the job was cancelled five minutes after its 30-minute
# cap, and GitHub kept no log at all. On a Linux workstation it kills the whole
# session. macOS's BSD `kill` parses the same argv correctly, so no local run
# shows it. Measured in `ubuntu:24.04`; procps-ng 4.0.2 (Debian bookworm) kills
# the group leader alone instead. A CI job that is CANCELLED with no log is a
# runner that was killed, not a slow test. What a reused interpreter gives up is process
# isolation, which conformance Section DRS checks rather than assumes, over
# the committed corpus only.
#
# CI replays the 193 committed inputs (no `corpus/` there): 107 until #669
# added 14, 121 until #667/#670 added 10, 131 until #666/#685 added 10,
# 141 until #641/#691 added 17 committed contact_card seeds (four two-fault
# rows were added and then moved to Section RTS check 5 inside the same
# branch, so the net is +17, not +21), 160 until #641's bundle_file slice
# added 13 bundle_file seeds (2026-11-07; 9, plus four `_below` twins from
# the PR #718 review), 173 until #719 gave each of block_file's five
# equality checks a seed on its other side, 178 until the PR #720 review
# added `magic`'s other side on block_file and bundle_file plus a
# block_file `aead_ct_len` truncation, 181 until #646 added a second
# `diff_regressions/manifest_body/` two-fault witness, 182 until the PR #722
# review added two more (a group-A tolerance witness and a rule-4 order pin),
# 184 until #723 added `manifest_body/toplevel__integer.bin` (a non-map body),
# 185 until #623 added seven `manifest_body/arraysort__*_tail.bin` seeds,
# 192 until #624 added `manifest_body/keyorder__payload_byte.bin`.
# Re-measure with
# `ls core/fuzz/seeds/*/* core/tests/data/diff_regressions/*/* | grep -v gitkeep | wc -l`.
# The 5.98 s test body
# and 36 s step quoted in #656 measured the per-input spawn; re-measure before
# quoting a CI figure. Do not compare a STEP duration against a test body.
# #641 added 57 generated single-fault seeds for block_file and record (#670
# added 3 more record rows, a default present), and later 13 for bundle_file
# from the same generator; regenerate with
# `cargo test --release --locked -p secretary-core --test rule_token_seeds -- --ignored generate_rule_token_seeds`.
# #667 added 7 `nesting__` seeds (4 record, 3 manifest_body) from their own
# generator; regenerate with
# `cargo test --release --locked -p secretary-core --test nesting_depth_seeds -- --ignored generate_nesting_depth_seeds`.
# #666 added 10 more manifest_body seeds: 8 `wellformed__*` from a new
# generator (`core/tests/well_formed_seeds.rs`, regenerate with
# `cargo test --release --locked -p secretary-core --test well_formed_seeds -- --ignored generate_well_formed_seeds`)
# plus 2 more `nesting__257_unknown_bignum_{narrow,wide}` rows from the
# nesting_depth_seeds generator above.
#
# `-p secretary-core` is not a way to avoid rebuilding the CLI and bridge
# crates — `core`'s [dev-dependencies] pull in the bridge, which depends on
# the CLI, so both are built either way (measured: both appear in the CI
# step's own log). What `--workspace` adds is the Tauri desktop crate, the two
# FFI wrapper crates and the browser host, plus re-running the whole suite.

# Lint — must stay clean with -D warnings (covers both lib + test targets)
cargo clippy --release --workspace --tests -- -D warnings

# Doc links — must stay warning-clean (#92 CI gate; rustdoc only documents the
# cfg-active code, so run on both Linux and macOS to catch platform-gated links).
# Gotcha: widening a `use` can red this gate without touching a single doc
# comment — a bare `[Foo]` shorthand only resolves once `Foo` is imported, and
# once it does, a pre-existing explicit `[Foo](crate::path::Foo)` link becomes
# REDUNDANT and trips `redundant_explicit_links` (#542 hit this: widening
# `use crate::crypto::secret::Sensitive;` to `{SecretBytes, Sensitive}` made a
# neighbouring explicit `[SecretBytes](crate::crypto::secret::SecretBytes)`
# link redundant in the same stroke).
# The second form checks private and pub(crate) doc comments too (#799). It
# has caught everything the first does so far (a public item linking to a
# private one warns in both), but rustdoc promises no superset, so CI runs
# both. A `[[memory-name]]` marker in a doc comment is an unresolved link.
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --document-private-items

# Format
cargo fmt --all

# Assert the lean mobile-binding boundary (#189): notify/clap must NOT leak into
# secretary-ffi-{uniffi,py,bridge}. `--self-test` first proves the matcher fires
# on a known-positive control (secretary-cli) so a green guard is never vacuous.
bash ffi/scripts/check-lean-binding.sh --self-test
bash ffi/scripts/check-lean-binding.sh

# Assert no `privacy: .public` log line renders an error by hand (#467): the only
# sanctioned renderer is `diagnosticDetail`. Same `--self-test`-first discipline,
# two-sided here (must fire on a known-positive AND stay silent on a
# known-negative). Pure grep — runs on Linux, wired into test.yml.
bash ios/scripts/check-public-log-hygiene.sh --self-test
bash ios/scripts/check-public-log-hygiene.sh

# Assert no raw Throwable reaches logcat (#472). logcat has NO redaction concept,
# so rule A pins every logcat sink — `android.util.Log` AND the stdout/stderr the
# runtime redirects into it — to one sanctioned file (SecretaryLog) whose
# signatures make the unsafe 3-arg call unrepresentable; rules B1/B2/B3/C deny
# hand-rendering a throwable into a String. Same --self-test-first discipline.
bash android/scripts/check-log-hygiene.sh --self-test
bash android/scripts/check-log-hygiene.sh

# Assert no error payload crossing the FFI carries a runtime String nobody
# has vouched for (#474, #480, #486). RecordError::DuplicateKey formatted a
# decrypted CBOR field name, which is why both platforms once redacted whole
# error arms. Four scan roots (`core/src/**`, the FFI bridge, and the two
# binding wrapper crates) under five rules: E1 data-free-by-construction
# declarations (all four roots); E2 six PINNED gated field names, each
# declared with the type spelling that root accepts (per-root as of #500:
# `Detail` on the bridge, `String` on the two wrappers); E3 gated
# construction sites must be a string literal, a call into that root's
# sanctioned `detail::*` module, or a same-name re-wrap — nothing else
# (bridge + both wrapper roots; a fifth shape, the wrapper-only single-hop
# DTO pass-through, was retired in #497/#500 once all four of its sites
# moved onto a sanctioned constructor); E4 `impl GatedDetail` pinned to one file
# (bridge-only); E5 `format!` / `format_args!` confined to each wrapper crate's
# own detail.rs, and no rename of either (wrapper-only); E6 the `Detail(` tuple-struct constructor pinned to that
# same one file, and no submodule declared there beyond `private`/`tests`
# (bridge-only, #515 — Rust privacy is module-SUBTREE scoped, so without
# this a one-line `mod ext;` relocates minting into an unreviewed file).
# Default-deny: an unrecognised payload type is a FAILURE, not a pass.
uv run scripts/check-error-payload-hygiene.py --self-test
uv run scripts/check-error-payload-hygiene.py

# Assert the bridge's `test-support` feature is enabled ONLY from a
# [dev-dependencies] section (#500). `Detail::for_test` can mint a `Detail`
# from arbitrary runtime text; it is absent from shipped artifacts ONLY
# because Cargo's resolver v2 declines to unify a DEV-dependency's requested
# features into a non-test build. This guard denies the manifest line that
# would put it back — including via a feature ALIAS that transitively reaches
# it — over a `tomllib` parse, not a line matcher.
uv run scripts/check-test-support-placement.py --self-test
uv run scripts/check-test-support-placement.py

# Assert no move-out construct defeats a zeroize-on-drop wrapper (#521).
# `mem::swap`/`replace`/`take`/`forget` and `ManuallyDrop` do not merely leak —
# they make the wrapper's own wipe VACUOUS, so the code still looks protected.
# Tree-wide over EIGHT roots, NOT scoped to a `build` closure (ManuallyDrop is
# not confined to one), and test code IS scanned: #496 proved a `#[cfg(test)]`
# carve-out is fail-OPEN. Same --self-test-first discipline; probes go to
# `mktemp -d`, never the source tree (cf. #516).
#
# FAILS CLOSED ON ITS OWN WIRING, which the first version did not: a declared
# root that is MISSING or holds no `*.rs`, a `grep` that exits >=2 (unreadable
# file, bad ERE), an unparseable root manifest, and an unrecognised CLI
# argument are each fatal. Every one of those used to print `OK` and exit 0 —
# a tree containing none of the roots reported "OK (6 roots, …)" having read
# nothing, which is #496's `Path.rglob` fail-open restated in bash. The
# self-test now drives `run_guard` itself (not just the matchers) and asserts
# the EXIT CODE in both directions.
#
# ROOT COVERAGE IS CHECKED AGAINST THE MANIFEST, the treatment #505 gave the
# payload guard: a `[workspace] members` entry with a `src/` that is in
# neither SCAN_ROOTS nor UNSCANNED_MEMBERS is a hard failure. That is what the
# first version needed — it hand-listed six roots and omitted
# `browser/secretary-browser-host`, a secret-bearing member (device secret,
# master password) holding two live S1 producers, so its "the census is empty"
# and "ships with an EMPTY allowlist" claims were properties of the root list
# rather than of the tree. The allowlist carried those two reviewed rows until
# #549 moved both sites onto core's zeroize wrappers; it is empty again.
#
# LIMITS (see the script's own header for the full text): both rules match by
# SPELLING, not resolved identity. Module/item aliasing is NOT symmetric — a
# `use std::mem as m;` then `m::swap(..)` evades rule S1 entirely (neither the
# import nor the call site contains a `mem::<verb>` substring), while aliasing
# `ManuallyDrop` still requires writing that identifier once on its `use` line,
# which S2 matches — do not flatten the two into one claim. Every rule reads
# TEXT, not expanded macros, so a macro-generated move-out is invisible. Trees
# that are not workspace members are outside the manifest check entirely
# (`core/fuzz` is `exclude`d), as is any non-`src/` directory inside a member —
# so `core/tests/**`, `cli/tests/**`, `ffi/*/tests/**` and `core/examples/` are
# unscanned. Zero live producers of the aliasing evasion today; tracked as
# #545, same root cause as #512/#517. Do not widen the regexes to close it —
# #545 owns that, deliberately deferred so this LIMITS text and the guard's
# actual behaviour don't drift apart.
bash scripts/check-secret-slot-hygiene.sh --self-test
bash scripts/check-secret-slot-hygiene.sh

# Assert CI still runs each gate in its `REQUIRED_STEPS` table on the Linux leg
# (#657): a STEP deleted from a required job is silent, since the job still
# goes green. Parses test.yml + rust-lint.yml (a grep would match a
# commented-out step); adding a CI gate worth keeping means adding a row there.
# --self-test runs in-memory controls (one per reason in the hand-listed
# ALL_REASONS, which `Finding` enforces) plus end-to-end exit-code checks on a
# mktemp tree. See the script header for LIMITS.
uv run scripts/check-ci-wiring.py --self-test
uv run scripts/check-ci-wiring.py

# Mutation testing: run the harness, do not hand-roll one (#644)
# This repo cites mutation results as evidence in CLAUDE.md and in every
# handoff. Until #644 nothing checked that the mutation took effect, and
# three distinct mechanisms had each produced a GREEN that proved nothing:
# stale bytecode on a size-preserving edit, a later class-body assignment
# silently overriding an earlier splice, and a mutation left applied by a
# stalled worker. All three were caught by someone finding a result
# SURPRISING, which stops working the moment a mutation is expected to be
# green by design — there a false green and a true green are
# indistinguishable by inspection. Runs in NO workflow: a per-slice
# investigative tool invoked by hand, its results enforced by review, not
# CI — a deliberate scope decision (design spec's "Out of scope"), not a gap.
#
# Write the spec to the session SCRATCHPAD, never the source tree (#516).
# `--self-test` first, as with every other guard. It reproduces false greens
# 1 and 2 as `Control` rows (C1 stale bytecode; C2 a splice overridden by a
# later assignment — the one the harness exists for), false green 3 as the
# standalone check C3 (an undrained journal, driven through the REAL
# entrypoint with a valid spec so the exit code discriminates), a timed-out
# gate credited as a catch (C12, and its baseline twin C13), and a claimed
# test that PASSES while another fails (C14 — libtest prints `test x ... ok`
# for every passing test, so a whole-output substring match credited it as
# the catch; PR #652 review). Every one of the ten `Outcome` values has a
# check; `RESTORE_FAILED`'s is a `STANDALONE_CHECKS` registry row, not a
# `Control` row, because reaching it needs corrupting a backup behind the
# harness. 22 checks (20 until #661 added C15/N5) — the number is DERIVED
# from the three tables, censused against the labels that actually ran, AND
# pinned by name in `test_controls.py` (a dropped row plus its function used
# to leave both layers green at "16/16"); re-measure rather than quoting this
# one.
uv run scripts/mutate.py --self-test
uv run scripts/mutate.py "$SCRATCH/mutations.toml"
#
# A Rust row whose mutation lives in an INTEGRATION TEST needs a scoped probe:
# `probe = { package = "secretary-core", test = "<target>", features = [..] }`.
# The unscoped probe builds the library only, so every `core/tests/**` row read
# NOT_LIVE whatever its gate did, until #649's slice added the two keys.
# That cargo names the test EXECUTABLE under `--test` (which is what makes a
# scoped row live) is pinned since #661 by the control pair C15/N5: one
# `tests/*.rs` edit in the `mutdemo` fixture, NOT_LIVE unscoped and live
# scoped (`scripts/mutation_harness/controls_rust.py`).
# A GREEN row with a scoped probe must name that scope in its GATE —
# `--test <target>` (or `--test=<target>`) and each feature, or
# `--all-features` — or the spec is refused (exit 2): otherwise the probe can
# see a mutation that the gate never compiles, and the row reports
# GREEN_AS_EXPECTED for a mutation nothing ran (#662 review). It is a spelling
# check; a gate that builds the target another way (`--workspace`) must still
# write the scope out.
#
# A PYTHON probe imports its module in the HARNESS's interpreter, which has
# none of `conformance.py`'s PEP 723 deps — so a probe on any module reaching
# `cbor2` (e.g. `conformance_lib.diff_replay`) reads NOT_LIVE with an import
# traceback. Launch the harness with those deps instead:
#   uv run --with cryptography --with pynacl --with "pqcrypto<1" \
#     --with argon2-cffi --with blake3 --with cbor2 scripts/mutate.py SPEC
# The probe `expr` must evaluate to a STRING (it is compared against
# `repr(equals)`), and an `expect_red` name is matched as a whole token whose
# edges may not be `-`, `.`, `/` or a word character. So a name must be
# written WITH any leading `--` its title has: `--diff-replay-serve ...`
# matches `FAIL: --diff-replay-serve ...` (the character before it is a
# space), while `diff-replay-serve ...` does not, because a `-` precedes it.
# This line said a title starting with `--` "can never be matched", which
# executing `gate.names_a_red` disproves (#662 review).
#
# Exit codes: 0 every row as declared; 1 a rendered table with a finding;
# 2 refused to start (dirty/corrupt journal, bad spec — including a `path`
# that is not an existing file); 3 aborted, a restore could not be trusted,
# THE TREE MAY BE DIRTY; 4 aborted by a harness error, tree restored,
# traceback on stderr. Every non-success row also prints a DIAGNOSTIC block
# to stderr (why liveness failed, or the tail of the gate output), so the
# table the handoff pastes carries only what a reader needs to INTERPRET a
# row. Stated as that RULE and not as a column count: #651 added a sixth
# column (Gate) and five documents were still asserting "five", this line
# among them (#656 review).
#
# An interrupted run leaves a JOURNAL rather than a mutated tree, and the
# next invocation REFUSES to start until it is drained:
uv run scripts/mutate.py --drain

# The harness's own unit tests (280 tests; RE-MEASURE — it said 238 for a slice
# after the count moved, #656 added seven, the scoped Rust probe thirteen, the
# #662 review sixteen and #661 two). Use the MODULE form — a bare `pytest`
# invocation intermittently hangs at 0% CPU on some machines. The four
# cargo-backed controls (C10, N4, C15, N5) can take minutes and queue on the
# package-cache lock behind any parallel cargo;
# `-k "not C10 and not N4 and not C15 and not N5"` is the fast loop:
uv run --with pytest python3 -m pytest scripts/mutation_harness -q
```

### Python paths

This repo uses `uv` exclusively — **never `pip` / `pip3` / `python -m pip`**.

```bash
# Run the conformance script (proves docs/ alone is sufficient to decrypt the golden vault)
uv run core/tests/python/conformance.py

# Detect drift between docs/*.md test-name citations and core/ Rust code
# (use --self-test to validate the script's own heuristics; --audit-allowlist to
# flag allowlist entries whose underlying citation now resolves)
uv run core/tests/python/spec_test_name_freshness.py

# Run the fuzz monitor's pytest suite (test_monitor imports monitor.py, which
# imports nicegui at module load, so the dashboard dep must be on the path too)
cd core/fuzz && uv run --with pytest --with "nicegui>=2" pytest test_monitor.py -v

# Launch the NiceGUI fuzz dashboard at http://localhost:8080
uv run core/fuzz/monitor.py

# Cross-language conformance KAT replay (B.6 v1; read-only FFI surface).
# Each runner loads core/tests/data/conformance_kat.json and asserts the
# Swift / Kotlin uniffi binding produces the same observable output as
# the Rust bridge replay (which runs every cargo test).
bash ffi/secretary-ffi-uniffi/tests/swift/run_conformance.sh
bash ffi/secretary-ffi-uniffi/tests/kotlin/run_conformance.sh

# Regenerate conformance_kat.json after an intentional protocol change
# (diff is human-reviewed before commit; expected diff is scoped to
# read_block_happy.expected.records and nothing else):
cargo test --release --workspace -- --ignored generate_conformance_kat --nocapture
```

### Fuzz harness (`core/fuzz/`)

Has its own `Cargo.toml` and **is excluded from the workspace** (see `[workspace] exclude = ["core/fuzz"]` in the root manifest). Needs a path-scoped nightly toolchain — Homebrew's cargo on macOS will mask rustup's nightly, prepend explicitly:

```bash
cd core/fuzz
PATH="$HOME/.rustup/toolchains/nightly-2026-04-29-aarch64-apple-darwin/bin:$PATH" cargo fuzz run <target>
```

Eight targets: `vault_toml`, `record`, `contact_card`, `bundle_file`, `manifest_file`, `manifest_body`, `block_file`, `device_file` (`manifest_body` since #596; it fuzzes the decrypted manifest body, which `manifest_file` never reaches). Promotion workflow (crash → minimize → durable regression KAT) is in [core/fuzz/README.md](core/fuzz/README.md). Promoted regressions live under `core/tests/data/fuzz_regressions/` and replay through the regular `cargo test` run (no nightly required).

## Architecture you can't get from grepping

### Spec is normative; code implements the spec

`docs/crypto-design.md` and `docs/vault-format.md` are not generated docs — they're the contract. A clean-room implementation in any other language must be possible by reading `docs/` alone, and that property is enforced by `core/tests/python/conformance.py`, which depends on no `secretary` code — only generic crypto primitives declared via its PEP 723 header (`cryptography`, `pynacl`, `pqcrypto`, `argon2-cffi`, `blake3`, `cbor2`; top-level imports stay stdlib-only, these are lazy-imported) — to:

1. Decap + AEAD-decrypt + hybrid-verify the `core/tests/data/golden_vault_001/` reference vault.
2. Replay 12 CRDT merge KATs from `core/tests/data/conflict_kat.json` cross-language.
3. Run the `--diff-replay` mode used by the fuzz harness for decoder-agreement checks.

Practical consequence: when a Rust change alters observable byte format or merge semantics, the spec doc is the first thing to update, and `conformance.py` is the test that proves the docs and code still agree. **Don't fix divergence by changing one side silently.** A disagreement is one of: Rust bug, Python bug, or spec ambiguity — all three need to be resolved explicitly.

**`conformance.py` is a thin entrypoint over `conformance_lib/` (#593).** The file
was 6849 lines; it is now 156 again (156 until #550's dependency-bound comment,
160 until #660's strict argv parse, 162 until #682 moved the section loop
into `sections/registry.py`'s `run_sections`),
over an **87**-file package (re-measured at #683's Section VT split; see the
dated re-measurement entries below) whose largest module is
`codec/scanner.py` at **497** lines (479 until #615's `Rule62` enum, three
lines under the threshold), then `sections/nesting_depth.py` at 492 and
`sections/manifest_canonicality_cause.py` at 492 (re-measured at #624, whose
MCC docstring line took `manifest_canonicality_cause.py` 491 -> 492) —
**none** past the 500-line split threshold since #683 split
`sections/value_type_discipline.py` 850 -> 450 (out to
`value_type_cases.py` 241 and `value_type_trash_entry.py` 202; 456 and
206 since #687 gave checks 2 and 2b execution counts) and
`sections/value_type_structure.py` 550 -> 420 (check 4b out to
`value_type_dispatch.py` 143). That count was three at the #689 merge-base,
two after #641/#691 shrank `sections/nesting_depth.py` 30 net lines (522 ->
492) while deleting the now-callerless `reject_excessive_nesting` and its
content-blind entry-point machinery, three again after #723 grew
`codec/manifest_decode.py` 498 -> 501, and two from #725 until #683 (#725
split its shape checks out to `codec/manifest_shape.py` (154), taking it 501
-> 371 and out of the top six). `nesting_depth.py` and
`manifest_canonicality_cause.py` are an exact TIE at 492 since #624 (it led
by one line before; not the five-line gap the paragraph below still
narrates as current). **This is the THIRD
consecutive slice in which a review round moved these numbers after the
docs commit measured them**, which is what the rest of this paragraph is
about; the PR #689 review grew
`value_type_discipline.py` 761 -> 834 (the `_CHECKS` driver table; written
down as 828 first, then corrected by the ONE further edit that moved a
docstring inside its class — a fourth occurrence, inside the paragraph that
narrates the first three),
`nesting_depth.py` 491 -> 522 and `manifest_decode.py` 474 -> 498, breaking
the exact 491 tie the previous sentence had just been rewritten to record
and moving `nesting_depth.py` from a tie for third to second outright.
`scanner.py` (479) and `manifest_canonicality_cause.py` (491) did not move a
line and still changed rank. The file count is unchanged at 78. `nesting_depth.py` went 457 -> 446
in the slice's first fix wave and 446 -> 451 -> 472 after it, the last step in
the PR #684 review's fix round, which moved it from sixth to fifth. The 458 and
446 this line carried were measured at the docs commit and grown by a LATER
commit (`38427086`) -- this paragraph's own warning, restated one slice on.
**It happened again, in the very next slice — twice over, in two different
commits of the same fix wave.** The well-formedness-walk branch's own final
review fix wave grew `value_type_discipline.py` 658 -> 761 and
`manifest_decode.py` 460 -> 474, and grew `nesting_depth.py` 472 -> 491 —
enough on its own to erase the five-line gap under `manifest_canonicality_cause.py`
(486 at the time), moving it from fifth to a TIE for third rather than past
it. `codec/scanner.py` (479, unchanged) stayed fourth-or-fifth either way.
None of those commits touched the file count, which is still 78. The docs
commit these figures were last written against (`db6b1f5b`, #684) did not
re-measure after this slice's own fix wave landed on top of it — this
paragraph's "re-measure at the MERGE" instruction, missed at the very next
opportunity to follow it.

**Then the commit written to fix that drift committed a second copy of it,
inside the same fix wave.** That commit's own prose correction to
`sections/manifest_canonicality_cause.py` (three stale mentions of
`reject_floats_and_tags` naming it the manifest path's rule-4 pre-pass, when
`walk_body` had already taken that role) was itself +13/-8 lines (net +5;
the "+8/-3" written here first was the only unverified number in the
paragraph about not writing down unverified numbers — `git log --numstat`
gives the real pair, PR #689 review), growing the
file 486 -> 491 in the course of fixing an unrelated finding — an exact TIE
with `nesting_depth.py`, not the five-line trailing gap that same commit's
CLAUDE.md edit still reported, because the figures above were written
*before* that file's own edit landed and never re-measured after. This is
the NEIGHBOURING-NUMBER COPY this file names a few sections down (`#679`
review, `scanner.py` 476 taken from the wrong sentence) restated as a
same-commit, same-file case: measuring a file, then editing that same file
later in the same commit, without a second `wc -l` before writing the
figure down.
Re-measured at #641/#691 (this slice's own merge, 78 -> 80 files:
`codec/card_rules.py`, `sections/rule_token_seeds_ordering.py`), which
touched `sections/nesting_depth.py` 522 -> 492 (net -30: +17/-47 across the
slice, from deleting `reject_excessive_nesting`'s NDL check-4 sub-case and
the callerless content-blind traversal it drove — see "Nesting depth and
record default omission" below) and `sections/rule_token_seeds.py`
397 -> 347 (net -50: the contact-card single-fault generator was added to
it, and its card-specific ORDERING cases moved back OUT into the new
`sections/rule_token_seeds_ordering.py`, a net shrink), and moved nothing
else the top six holds a line count for. **The `codec/card.py` figure in
this paragraph has now been wrong three times running, which is worth more
than the figure.** It read "256, +121 net" at the docs commit while `wc -l`
said 259; the #698 review corrected it to 276 and then grew the file again
in the same review, to 281. Measuring a file and then editing that same
file later in the same change, without a second `wc -l`, is the
NEIGHBOURING-NUMBER COPY's sibling and the reason every figure here says
RE-MEASURE. RE-MEASURED at the #698 review,
which moved two more: `sections/value_type_structure.py` 507 -> 550 (check
4b now probes `card.py` too) and `sections/rule_token_seeds.py` 347 -> 392
(the default-deny class table). Current top six, measured (re-measured at
the PR #718 review, whose RTS check 0 and `bundle_file` rows grew
`sections/rule_token_seeds.py` 443 -> 489 and pushed `codec/scanner.py`
(479) out of the six; then #719 grew it 489 -> 496, from sixth to fourth;
then the PR #720 review moved its class tables out to the new
`sections/rule_token_seed_classes.py` (133), taking it 496 -> 382 and out of
the six, and `scanner.py` back in; then #725 split
`codec/manifest_decode.py` 501 -> 371, taking it out of the six and
`sections/required_key_determinism.py` back in; then #615 grew
`codec/scanner.py` 479 -> 497, from fifth to third; then #624 grew
`manifest_canonicality_cause.py` 491 -> 492, tying fourth; then #683 split
the two Section VT modules, 850 -> 450 and 550 -> 420, from first and second
to fourth and fifth; then #687 grew `value_type_discipline.py` 450 -> 456,
no rank moved):
497 `codec/scanner.py`, 492 `sections/nesting_depth.py`,
492 `sections/manifest_canonicality_cause.py`,
456 `sections/value_type_discipline.py`, 420 `sections/value_type_structure.py`,
390 `sections/required_key_determinism.py` — NONE past the 500-line threshold
since #683 (two before it; `codec/manifest_decode.py` was a third at 501 from
#723 until #725). The concrete effect of #641/#691 on the ranking:
`nesting_depth.py` fell out of
the "past the 500-line threshold" set entirely (522 -> 492, now under 500)
and dropped from second place to a near-tie against
`manifest_canonicality_cause.py` (492 vs 491, one line apart, where it
previously led by 31) — fourth/fifth then, third/fourth from #725, fourth/fifth again since #615,
and tied for fourth since #624 (492 each).
`codec/card.py` (135 -> 281, +146 net) and `codec/well_formed.py` (212 ->
199, -13 net) also changed substantially but neither was ever in the top six
and neither entered it.
Re-measured at #667/#670 (75 -> 78 files: `sections/nesting_depth.py`,
`sections/nesting_depth_bodies.py`, `sections/record_defaults.py`), which grew
`manifest_decode.py` 450 -> 460 (the depth pass is its first statement) and
`sections/rule_token_seeds.py` 391 -> 397 (the `nesting__` exclusion), and
moved nothing else in the top five. **The ranking this replaced was stale on
`main` the day it merged.** It named `manifest_canonicality_cause.py` (486)
the largest, with the two Section VT modules at 407 and 391 and
`manifest_decode.py` at 446. Those figures were measured at #669's docs commit
`7e638ce0`, BEFORE the #679 review's fix commit `80119051` grew the three files
to 658, 507 and 450 without anyone re-running `wc -l`; `git show
db6b1f5b:<path> | wc -l` gives all three. Its "exact TIE at 391" fell with it.
A review round moves line counts after the docs commit has measured them, so
re-measure at the MERGE. Before that, #669 grew `manifest_decode.py`
418 -> 446 and did **not** touch `codec/scanner.py`: that file is 479 at
#669's merge-base AND at its head, and an earlier draft of this line wrote
"`scanner.py` 476 -> 479", taking the 476 from the #641 sentence below — the
NEIGHBOURING-NUMBER COPY this very paragraph warns about, committed inside it
(#679 review). #669 displaced `sections/required_key_determinism.py` (390,
unchanged) out of the top five without it moving a line. Re-measured at #669
(72 -> 75 files).
Re-measured at #641, which added six modules (66 -> 72) and SHRANK
`scanner.py` 484 -> 474 by moving its UTF-8 and simple-value predicates out to
`codec/cbor_faults.py` (476 after that slice's review round lengthened one
docstring), without moving the top five. Before that, re-measured at #655,
which grew the entrypoint 136 -> 156 (the
`--diff-replay-serve` branch) and added `sections/diff_replay_serve.py`
without moving the top five. Before that, re-measured at #634, which grew `scanner.py` 468 -> 484 and
`manifest_decode.py` 405 -> 418 (both gained rule tokens) and added
`sections/rule_token_vocabulary.py` plus `codec/manifest_rules.py`.
The top slot changed hands twice inside
#613 alone — 388 at the first pass, 472 after the review round — so treat any
ordering here as stale on sight (52 files at the #593 split;
#594 added
`sections/manifest_uniqueness_kat.py`; #597 added three, and its review round a
fourth; #600 added `codec/array_uniqueness.py`, and its review round
`sections/manifest_uniqueness_writer.py`; #604 added
`sections/manifest_canonicality_cause.py`; #613 added
`sections/manifest_canonicality_corpus.py`; #587 added
`sections/manifest_sentinel_writer.py`; #618 added
`sections/manifest_precedence_kat.py`). Re-measured at #618, which put TWO
`codec/` modules into the top five for the first time — `scanner.py`
344 → 468 (the `_scan_item` visitor, `DuplicateMapKey`, and the shared
rule-4 predicate) and `manifest_decode.py` 382 → 405 (the rule-4 pre-pass) —
displacing `required_key_determinism.py` and `merge/records.py` by two places
each without either changing at all. **Beware the neighbouring-number
copy:** #618's first pass wrote `scanner.py` as "382 → 441", taking 382 from
`manifest_decode.py`'s before-figure on the very next line; the real
before-figure is 344, so it recorded +59 for a +124 change. It also claimed
the file count "was stale by one … #587 left 61", which is false in both
halves — the merge-base said 62 and the merge-base tree held 62. Both were
caught in review by re-running `wc -l` and `git show <merge-base>:`, which
is the only way any number in this paragraph should be written.
`sections/manifest_uniqueness_kat.py` — 425 lines and top of the
list at #600 — is 340, no longer in the top six at all. A rank stated where
there is a near-tie is how the next measurement reads as drift.

**Re-measure before citing those numbers.** The sentence above read "largest
module is still `merge/records.py` at 383 — by ONE line over
`sections/required_key_determinism.py` at 382" through three PRs, and every
part of it was wrong by #600's review: `required_key_determinism.py` had been
390 since #605, so the ordering was already inverted, and #600 itself grew
`sections/manifest_uniqueness_kat.py` to 425 — past both — while editing that
very sentence's file count and leaving the ranking untouched. The #608 review
split the writer half out to `sections/manifest_uniqueness_writer.py`, which
is what puts `required_key_determinism.py` back on top. A ranking of three
numbers that drifts every slice is worth measuring rather than quoting. Two
properties are
load-bearing and a change that breaks either defeats the point of the split:

- **The PEP 723 header in `conformance.py` is the SOLE dependency declaration.** There
  is no `pyproject.toml` and the package declares nothing of its own. Adding one would
  let the installed set drift from the declared set, which is the clean-room claim.
- **`uv run core/tests/python/conformance.py` must keep working verbatim from any
  working directory.** Three callers depend on the exact invocation — this file, the
  `clean-room conformance` job in `test.yml`, and `core/tests/differential_replay.rs`,
  which starts it once per run as a `--diff-replay-serve` worker (#655; it used to
  spawn it per fuzz input). The `conformance_lib` import resolves because
  Python puts the ENTRYPOINT's directory on `sys.path[0]`; it is not a CWD property.
  Every fixture path hangs off one anchor (`fixtures.test_data_dir`) rather than being
  re-derived per helper, which is what made the one-level-deeper `__file__` a
  single-line fix instead of nine.

`main()` no longer carries each section three times (call, banner, `FAIL:` line) plus a
term in a 22-term `and` chain — omitting that term was silent and **fail-open**, scoring
a failing section green. `sections/registry.py` declares each section once and derives
all four. Its dual — a section module that exists but is never registered, which
produces no output and no failure — is closed by Section **REG**
(`sections/completeness.py`), which discovers drivers by SHAPE and compares against the
table. Both directions are mutation-proven. Adding a section means one `Section(...)`
row; forgetting it reds REG.

**A rejection detail is deterministic, and that is now a section rather than a
convention (#597).** **Three** of the seven required-key presence checks in
`codec/` were `for k in SOME_REQUIRED_SET: if k not in decoded: raise`, and a set
of strings iterates in hash order — salted once per PROCESS — so an input missing
more than one required key named a different one from run to run. The other four
already wrote `sorted(...)` by hand, which is what a hand-copied rule looks like
after a while: not one rule with a gap, seven independent copies of which three
were wrong. Only the
`detail` text moved (`status` / `error_class` were stable, and
`differential_replay.rs` did not compare `detail`, and until #634 scored EVERY
reject-vs-reject pair as agreement — the reason a WHICH-rule divergence was
invisible to the one harness that exists for cross-language decoder
agreement), so no gate was flaky; what it cost was a byte-exact `--diff-replay`
baseline, which needs `PYTHONHASHSEED` pinned — a trap for the one task that
wants such a baseline, proving a refactor changed nothing. All seven sites now
route through `codec/required_keys.py`'s `first_missing_key_in_sorted_order`,
which names the rule so a caller list does not have to remember it, and Section
**DET** pins three things: byte-identical probe output across eight
`PYTHONHASHSEED` values (spawned as subprocesses — a hash salt cannot be varied
from inside one interpreter), the lex-first choice with a per-case ambiguity
control (restoring the reported key must move the rejection onto the next one,
so the fixture's ambiguity is demonstrated by the DECODER rather than asserted
by its table), and both structural directions — every helper call site under
`codec/` has a case, and no `codec/` construct selects a key from a required-key
set without imposing an order first (a `for`, an `async for`, a comprehension, a
generator, or a set difference — the rule keys on the ORDER, not the statement
form).
**The structural half's limits are enumerated in
`sections/required_key_structure.py`, not here** — it was split out of the
section in the #605 review precisely so the rules and their LIMITS block sit in
one file and cannot drift from a summary. Read it there. The short version:
it scans `codec/` recursively and nowhere else; it recognises a required-key set
by NAME SHAPE (`REQUIRED` / `*_KEYS` / `*_FIELDS`, case-insensitively) or as a
bare set literal; it resolves no names, so `sorted` is whatever a module binds
to that identifier; and `ast.Subscript` iterables have no identifier to test.

**That paragraph used to be the overclaim it warns against**, which is worth
keeping on the record because it is this file's most-repeated finding turned on
itself. It opened "since a summary that names only the easy limit is the failure
mode this file keeps re-finding", named three gaps, and missed five — every one
of them a spelling of #597 that scanned GREEN when planted: a generator
expression or comprehension (the check walked `ast.For` only), `for k in
frozenset(X)` / `list(X)` (the docstring reasoned that an `ast.Call` means
"mediated", which is true of `sorted` and false of every other constructor),
`for k in mod.REQUIRED_KEYS` (`ast.Attribute`, not `ast.Name`), and
`absent = REQUIRED - set(d)` then `absent.pop()` — the idiom `wire/card.py`
itself uses, which the probe's docstring holds up as the sanctioned eighth site,
so the likeliest thing for a future author to copy without its `sorted(...)`.
The rules now key on WHAT IMPOSES AN ORDER rather than on which statement form
is written, and each of the five reds.

The census is a two-way set comparison keyed by enclosing function, and it now
also rejects TWO helper calls sharing one key — per-function parity is still
parity, and a second check inside `py_decode_trash_entry` scored GREEN under
`PASS 7 … each matched to its own case`. It matches both `helper(...)` and
`required_keys.helper(...)`; an `import … as` alias is still invisible. The
module defining the helper is no longer skipped, because it never needed to be
— a `def` is not an `ast.Call` — and the skip it replaced was keyed on
BASENAME, which once `rglob` started recursing silently dropped a live call site
in `codec/<sub>/required_keys.py`. `wire/card.py` is the one required-key check
deliberately outside the helper, reporting the whole sorted missing set instead.

**Checks 1 and 2 verify the tree check 3 scanned, and that is now asserted
rather than assumed.** `python -m` puts the child's CWD on `sys.path[0]` ahead
of `PYTHONPATH`, so running the verifier from a directory holding another
`conformance_lib` had the probe measure one tree while the scans read another —
measured PASS, all eight lines, on a tree carrying the verbatim #597 defect. The
child's CWD is pinned and the probe reports the package it loaded. Three sibling
fail-opens closed with it: a probe emitting `[]` skipped check 2 in full with no
issue and no diagnostic; `_HASH_SEEDS = ("0",)` passed while printing "across 1
PYTHONHASHSEED values"; and a row-shape mismatch raised out of `main()` as a
traceback with no `FAIL:` line.

**A value-type check that was never written is invisible to a census keyed on
checks (#669).** A wrong-type sweep — 439 bodies, one substitution from a
committed accepting base per target, both decoders run and compared — found
**16 acceptance divergences across 10 positions**, every one Python-accepts /
Rust-rejects, none reachable from any committed or corpus input, which is why
the replay reported full agreement throughout. Two mechanisms, and the second
is the one worth remembering:

- **M1 — `isinstance(x, int)` with no bool exclusion.** Python's `bool`
  subclasses `int`, so `isinstance(True, int)` is `True`, while `ciborium`
  gives `Value::Bool` and `toml::Value::as_integer` gives `None`. Eight
  replay-visible positions (`codec/card.py` x2, `codec/vault_toml.py` x6),
  plus two on `codec/trash_entry.py` — a STANDALONE decoder no replay target
  reaches, so no seed can pin it — and six more in `wire/vault_toml.py` plus
  TWO in `wire/card.py`, where the shape is `!= 1` (because `True != 1` is
  `False`) and bare `int(...)` coercions. Two copies in the tree were already
  correct — `codec/record_rules.py` in #641, `codec/manifest_decode.py` two
  weeks earlier in **#595** (`7fa4ddb3`; this line said "both (#641)", which
  `git log -S` disproves) — which is the #597 shape exactly: not one rule with
  a gap, several copies of one sentence, spanning three PRs, of which two were
  right. All twelve `codec/` positions now call `codec/integer_rules.py`; the
  eight in `wire/` do too. **`wire/card.py` was MISSED by #669 and found in the
  #679 review**, carrying both mechanisms at once — a bare `card_version != 1`
  (M1) and no check at all on `created_at` (M2). Its fix needed a rejection
  that NAMES the position to have any force: planting a bool changes the signed
  bytes, so the card's hybrid self-signature rejects the body whatever the type
  check does, and a check asserting only "rejected" passed with the fix fully
  reverted (measured). The `wire/` fixes are covered by Section VT's check 1c;
  check 3 still does not scan `wire/`.
- **M2 — the type check was never written.** `TrashEntry`'s two `Option`
  fields, `trash[].fingerprint` and `trash[].purged_at_ms`, were validated by
  NOTHING in `codec/manifest_decode.py` and accepted any CBOR value at all —
  on `manifest_body`, a target that is token-compared and replayed in CI.
  `BlockEntry` has no `Option` field, so those two are the whole class in the
  manifest schema.

**M2 was invisible to the grep that found M1, and that generalises:** a census
keyed on `isinstance(..., int)` can only find positions that HAVE a check.
"Has no check to find" is its own search — the identical lesson the
memory-hygiene memo records for a `.zeroize()` grep, arriving in a different
file. `record` swept clean (52 bodies, 0 divergences), the negative control
for both the method and #641's record work.

Section **VT** (`sections/value_type_discipline.py` +
`sections/value_type_structure.py`, plus `value_type_cases.py`,
`value_type_trash_entry.py` and `value_type_dispatch.py` since #683's split)
holds **eight** checks — five as shipped,
three added in the #679 review. Four are worth knowing:

- **Every check has a PASS LINE reporting what it RAN, and that is the
  review's structural lesson rather than a formatting choice.** As shipped,
  the five PASS lines were each computed from a DECLARATION (`len(CASES)`, a
  comprehension over the same table, an independently-recomputed module
  count), and `_trash_entry_issues` had no line at all — so deleting its
  `issues.extend(...)` call produced byte-identical output and `ok=True`. It
  is the only value-type cover `codec/trash_entry.py` has (no replay target
  reaches that decoder), and the census that claimed to guarantee it read a
  hand-written frozenset rather than the cases. Measured with a control:
  deleting the case row alone was silent, deleting the row AND the decoder's
  `fingerprint` type check together was **also** silent — a real check
  revertible with the whole verifier green. The coverage set is now DERIVED
  from the case table.

- **Check 3 is default-deny and denies CORRECT copies too.** `isinstance(...,
  int)` may be written under `codec/` only inside `integer_rules.py`. A
  hand-written `isinstance(value, bool) or not isinstance(value, int)` is
  still an issue, deliberately: "this copy is correct" is not the property
  worth enforcing when the defect was several copies of which two were.
  Its exemption is anchored on the FULL PATH and its scan set is FLOORED
  (`MIN_SCANNED_CODEC_MODULES`): keyed on `path.name` under a recursive
  `rglob` a future `codec/<sub>/integer_rules.py` was silently exempt, and
  with `CODEC_ROOT` resolving to nothing the rule PASSED printing "0 codec/
  modules scanned" — both #679-review fixes, both the fail-open shapes this
  file records by name.
- **A TOKEN-LESS row must not pass on any rejection.** `contact_card` and
  `vault_toml` had no taxonomy at #669, so "rejected" was check 1's whole assertion
  for 8 of its 16 rows — and they passed on a tree carrying #669's defect in
  full once the planted body was made to reject some other way (measured).
  Those rows now require the rejection to NAME the position and reject an
  encoder refusal. The same discipline is what makes check 1c non-vacuous:
  planting a bool in a card changes the signed bytes, so the hybrid
  self-signature rejects it whatever the type check does, and the first
  version of that check passed with `wire/card.py`'s fix fully reverted.
  Since #700 only `vault_toml` is token-less: VT's copy of
  `TOKEN_COMPARED_TARGETS` had missed #698's `contact_card`, so the card rows
  pinned no token. They pin `wrong_type` now, and a token-less row whose decoder
  names a rule is itself an issue, so a stale copy reds instead of weakening rows.
  The name-the-position check now runs on tokened rows too (#715 review): a
  token alone does not identify the position, since `wrong_type` covers nearly
  every card field fault.
- **Check 4 governs OPTIONAL keys only, and the scope is the rule, not a
  caveat.** Every key in `KNOWN − REQUIRED`, censused two ways against the
  cases that actually run (7 optional keys tree-wide). A REQUIRED key losing
  its check is a real defect it does NOT see; **#678** owns that, deferred
  because the obvious fix — a `*_VALUE_CHECKS` table the decoder iterates —
  would FLATTEN the interleaved type/sentinel checks that
  `_validate_manifest_shape` and Rust's `parse_manifest_map` both perform,
  changing which fault a two-fault body reports on a token-compared target.
  A guard that introduces a cross-language divergence is worse than the gap.
  An AST census was tried first and measured: 1 true positive, **39 false
  positives**, and it MISSED `trash[].fingerprint` — a package-global key set
  sees `fingerprint` checked under `blocks[]` and credits `trash[]` with it.
  Do not rebuild it.
- **Check 4b needed a NEGATIVE control to be worth anything.** Mechanism A —
  `record.py`'s total `check_record_value` dispatch whose `else` raises
  `UncheckedKnownKey` (#641's M8) — is probed per declared key. But every
  declared key HAS an arm, so deleting the raise was invisible to it
  (measured). It now also probes an UNDECLARED key and requires the
  fall-through to fire. Generalise: a totality check over the things that
  exist proves nothing about the fall-through that catches the things that do
  not.

The pairing of KNOWN to REQUIRED sets is **declared, never inferred**: the
five files use five naming conventions and a stem heuristic mis-paired six of
ten sets when prototyped. `codec/vault_toml.py` had no required set at all
until #669 added `REQUIRED_KDF_KEYS`.

**14 committed seeds** (`core/tests/acceptance_seeds.rs`, prefix
`valuetype__`) bind a Rust error VARIANT rather than a rule token, because
`contact_card` and `vault_toml` had no token taxonomy when they were written
(#669; `contact_card` gained one in #641/#691, `vault_toml` still has none) — and the
variant is finer anyway, separating `WrongType` from `InvalidByteLength` on
one field. Its census is scoped to that prefix: `manifest_body/` already holds
46 seeds from **two** other generators (`manifest_canonicality_kat` writes 40
across five prefix groups — 32 until #623, 39 until #624 —
`manifest_uniqueness_kat` 6;
`manifest_precedence_kat` writes none — the "three" this line used to carry
miscounted prefix GROUPS as generators, #679 review), and
`rule_token_seeds.rs`'s "every file containing `__`" rule would claim all 46.
Three substitutions per manifest key so a PARTIAL fix reds — genuinely three
independent checks for `purged_at_ms` (bool / type / range), but only TWO for
`fingerprint`, whose `bool` and `text` rows are both answered by the same
`isinstance(fp, bytes)`. **Adding those seeds moved Section RTV's
`_CORPUS_TOKENS` from 6 to 8** — they are the first committed manifest bodies
to reach a schema fault at all, since those two keys were previously checked
by nothing. That edit is RTV working, not breaking; its failure message asks
for it by name.

**Nesting depth and record default omission closed the last two known
acceptance divergences (#667, #670), and both were spec silences, each ruled
in `docs/` before any code moved.** The first: Python accepted a `record` or
`manifest_body` nested past 256 that Rust refuses (measured to 995 levels on
the record and 993 on the manifest), and deeper still it raised
`RecursionError` instead of a verdict (#667 named only the record path). The second:
Python accepted `tags: []`, `tombstone: false` and `tombstoned_at_ms: 0`
present, which Rust's re-encode comparison refuses. No committed or corpus
input reached either. crypto-design §6.2 **rule 6** now bounds nesting at 256
for every canonical-CBOR document. It is not scoped to interpreted material,
so it binds inside unknown subtrees, and it outranks rule 4 on the manifest
through vault-format §4.2's well-formedness precondition. vault-format §6.3
now says **a default value is written by omission**. Load-bearing:

- **Rule 6 counts containers, never a scalar, and the approved wording did
  not.** It counted the innermost item as a level, so a scalar inside 256
  arrays sat at level 257. That was one level stricter than every shipped
  reader (ciborium 0.2.2 charges one level per array, map and tag, bar the
  short bignum below), and it was corrected in the design spec before `docs/`
  or any code took it. A tag IS a level although rule 4 forbids tags, so that
  a body breaking both rules is reported alike by every conformant reader.
  That is a requirement, not yet a fact of this tree: the manifest path
  reports a short bignum at level 257 under another rule (#666, below).
- **Rust: the record walk answers first, and ciborium's equal limit is
  pinned everywhere else.** `cbor/well_formed.rs`'s `open_level` refuses the
  257th level before ciborium sees the body. It keeps ciborium's variant and
  token (`CborDecode`, `malformed_cbor`), now always of kind `RecursionLimit`
  and with an offset, and excess depth now outranks an earlier tag the walk
  would have reported as rule 4. `every_decode_path_enforces_exactly_the_v1_limit`
  (`core/tests/nesting_depth_seeds.rs`) requires depth 256 not to be refused
  for depth, and 257 to be, on five paths -- `decode_manifest`,
  `block::decode_plaintext`, `ContactCard::from_canonical_cbor`,
  `IdentityBundle::from_canonical_cbor` and `record::decode` -- in four
  level shapes: plain arrays, a tag as the last level, indefinite arrays and
  a map-key chain. **This said "only the first four paths pin CIBORIUM; the
  record row pins the walk" until #666 wired the same walk into
  `decode_manifest` and `block::decode_plaintext`, then said "only
  `ContactCard::from_canonical_cbor` and `IdentityBundle::from_canonical_cbor`
  pin ciborium's limit" until #641/#691 wired the card onto the same walk
  too (`identity::card::from_canonical_cbor`'s
  `walk_first_item_checked(bytes, CardError::CborDecode)?` call).** Now only
  `IdentityBundle::from_canonical_cbor` pins ciborium's limit;
  `decode_manifest`, `block::decode_plaintext`, `ContactCard::from_canonical_cbor`
  and `record::decode` all pin the walk, which answers before ciborium ever
  runs. So a ciborium upgrade cannot move the spec's limit silently on any
  of those four, nor stop charging a tag or an indefinite container. It was named
  `ciborium_enforces_exactly_the_v1_limit_on_every_decode_path` and built
  arrays only until the PR #684 review. Over the full
  local `record` corpus (7,495 inputs, base against branch) **0 verdicts
  moved**, and 49 inputs moved from an `Io`/`Syntax` fault to
  `RecursionLimit`, under the same token. Those 49 were the pre-#667 WALK's
  own faults, a truncation or bad head later in byte order than the 257th
  level, not ciborium's: `record::decode` runs `walk_first_item` BEFORE the
  ciborium parse (`core/src/vault/record/decode.rs`), so a fault the walk
  found was always reported first -- ciborium never ran on them at all,
  which is the conclusive reason. Its `Io` always carries `offset: None` (`classify_de`)
  where these carried `Some(..)`, corroborating it for the `Io` inputs only.
- **Python HAD one traversal and two entry points; since #641/#691 it has
  ONE entry point, `walk_body`, and `reject_excessive_nesting` no longer
  exists.** At #666, `codec/well_formed.py`'s
  `_walk(.., check_content)` was reached through `walk_body` — the record
  since #641, and since #666 the MANIFEST and the TRASH ENTRY too — and
  through `reject_excessive_nesting`, whose only remaining caller was
  `codec/card.py` (that pass was CONTENT-BLIND: no UTF-8, simple-value
  or rule-4 fault, since none moves an item boundary; a tag still counted as
  a level). #641/#691 wired `codec/card.py` onto `walk_body` too (the same
  slice that wired `identity::card::from_canonical_cbor` onto the Rust
  walk — see "Nesting depth and record default omission" above), which made
  `reject_excessive_nesting` callerless; it was then deleted outright, along
  with the now-pointless `later_phases_scan_in_byte_order` flag discussion
  below (kept as history — the flag itself and the function it lived on are
  both gone from the tree; `grep -rn reject_excessive_nesting
  core/tests/python/conformance_lib` finds only comments narrating its
  retirement). Section NDL's PASS 4 count moved 8/8 -> 7/7 with it (the
  removed sub-case's property is now structurally unviolatable rather than
  actively checked — `check_content` gates only content checks, never the
  structural raises `walk_body` performs unconditionally — and remains
  double-covered by the pre-existing manifest truncation control and the
  contact-card "stray break" row).
  **Its `later_phases_scan_in_byte_order` flag is GONE (PR #689 review), and
  why is the point.** It let the CALLER declare what should happen at a
  structural fault the pass cannot walk past. The manifest passed `True` —
  return silently, because its later phase `_scan_item` meets the same fault
  at the same byte; the card and the trash entry passed `False` — raise,
  because their next phase is `cbor2.loads`, which is NOT a byte-order
  well-formedness check (it accepts a bare break inside a definite array;
  until the PR #684 review the pass was silent for all three, so a break
  ahead of a 300-level chain skipped rule 6 and was rejected by the ENCODER
  failing on cbor2's sentinel — the #608 shape). #666 then moved the
  manifest and the trash entry to `walk_body`, leaving the `True` arm — the
  one that SWALLOWS a well-formedness fault — with no production caller at
  all, reachable only from the Section NDL check that tested it. A
  documented fail-open defended solely by its own test is how the next
  decoder gets wired onto it on the strength of a caller list that no longer
  holds, so the flag was retired rather than re-documented; the pass now
  raises unconditionally, which is what its one caller already asked for.
  One copy of the traversal means one mutation reds every caller. A
  second copy would be the #618 shape. (This read "both entry points"
  until #698 — a present-tense claim left standing forty lines below the
  bullet recording that since #641/#691 there is ONE entry point,
  `walk_body`. #698 also deleted `_walk`'s `check_content` parameter, so the
  content-blind BEHAVIOUR the retired wrapper used is gone too, not merely
  callerless.)
- **The absolute value 256 is pinned by the committed seeds, not by Section
  WF.** Mutation N3 (Python's limit 256 -> 257) reddened Section NDL through
  check 6, its only absolute check: it compares the committed `nesting__`
  seed NAMES against names spelled from the constant. N3 left WF green. WF's twin rows, like NDL checks 1-4,
  are built FROM the constant: they prove the check is relative to it and say
  nothing about its value. On the Rust side the path pin ties the constant to
  ciborium's actual limit (mutation N1).
- **The manifest-path bignum edge was #666's, and it is CLOSED, not open.**
  This bullet used to describe a live divergence and end "wiring the walk
  into `decode_manifest` closes it" — that wiring happened in this same
  #666 slice, so read the rest of this bullet as history, not a residual.
  Before the walk was wired in: ciborium charges no level for a bignum tag
  over a DEFINITE-length byte string of at most 16 bytes. When the value
  fit 64 bits — every bignum of up to 8 bytes, plus a wider one whose
  leading bytes are zero — it folded to an integer, so a manifest whose
  257th level was one failed the re-encode as `non_canonical_unclassified`.
  Otherwise, in the 9-16-byte range, positive or negative, ciborium kept a
  `Value::Tag`, and Rust answered `rule4_tag_or_float` (`Canonical(TagRejected)`)
  where Python answered `NestingTooDeep` (`malformed_cbor`) at every width —
  a pair naming `malformed_cbor` is never tolerated. (A 16-byte negative
  whose top bit is set overflows ciborium's `i128`, a `Semantic` fault, so
  both sides said `malformed_cbor` there; from 17 bytes ciborium charges the
  level, so the divergence was bounded to the 1-16-byte range.) Now that
  `decode_manifest`'s first statement is the byte-level walk, a bignum at
  level 257 is refused as `RecursionLimit` (`malformed_cbor`) on BOTH sides,
  at both widths, before ciborium or `cbor2` ever see the tag —
  `the_walk_paths_charge_a_level_for_a_short_bignum`
  (`core/tests/nesting_depth_seeds.rs`) pins it on all three walk paths
  (`decode_manifest`, `block::decode_plaintext`, `record::decode`), and the
  two committed seeds `nesting__257_unknown_bignum_narrow.bin` /
  `nesting__257_unknown_bignum_wide.bin` pin it cross-language, because the
  two widths took different ciborium paths and both needed a seed. At #666's
  merge, the two remaining ciborium-only paths (`ContactCard::from_canonical_cbor`,
  `IdentityBundle::from_canonical_cbor`) still showed the old split — they
  were never in scope for that slice. **`ContactCard::from_canonical_cbor` is
  no longer a ciborium-only path (#641/#691)**: it now runs the same
  byte-level walk ahead of ciborium (see the bullet above), so the general
  257-level pin in `every_decode_path_enforces_exactly_the_v1_limit` covers
  it on the walk side. `the_walk_paths_charge_a_level_for_a_short_bignum`
  itself is still scoped to the three paths it had at #666
  (`decode_manifest`, `block::decode_plaintext`, `record::decode`) — this
  slice did not add the card to that specific short-bignum test, only to the
  general limit test above. `IdentityBundle::from_canonical_cbor` is the
  sole remaining ciborium-only path, on both tests.
- **The writer half is unenforced in both languages (#681).** No production
  path emits a 257-deep document from decoded input. An `UnknownValue` built
  in memory can, which is the #586/#600 writer-half shape.
- **#670's rejection IS the re-encode comparison, on both sides,
  deliberately.** `py_encode_record` omits the three defaults as
  `record_to_canonical` does, so `py_decode_record`'s existing comparison
  rejects a present default as `RecordNonCanonical`, at Rust's phase and
  with Rust's token. **That is not #608's backstop trap.** There, a reader
  rule §4.2 states on its own (distinctness) was being satisfied by an
  ENCODER refusal. §6.3 states no reader check apart from canonical form,
  and Rust has none, so no rule is answered by the wrong layer. Section RDO
  still asserts the writer half on its own (check 3). The class is confined
  to `record`: that was established by reading every encoder, and for the
  manifest's two optional `TrashEntry` keys also by execution.
- **Removing the Python depth check makes Section RTV RAISE, and since #682
  that is a named failure rather than a crash (mutation N4).** RTV decodes
  the committed `manifest_body/nesting__2048_unknown.bin` through the
  recursive `_scan_item`, which hits `RecursionError`. Until #682 that
  escaped `main()`: no `FAIL:` line for any section (they printed only after
  the loop) and every section after RTV, REG included, never ran, so the N4
  row declared `expect_red = []`. `sections/registry.py`'s `run_sections`
  now guards each section (`except Exception`: traceback to stderr,
  `FAIL: <title> (raised <Class>)`, run continues; `KeyboardInterrupt` /
  `SystemExit` still propagate), pinned by Section **SX**. Re-run through
  the harness, N4 is `RED_AS_EXPECTED` naming RTV `(raised RecursionError)`,
  WF (before RTV, whose line used to be lost) and NDL (after it, which used
  to be skipped). The per-section guards (MPR, DET, RDO, NDL) stay: they
  give per-case granularity the one runner guard cannot.
- **Coverage.** Section **NDL** (`sections/nesting_depth.py`, six checks,
  including a default-deny census of every top-level `py_decode_*` in
  `codec/**/*.py`, recursive since the review fix wave) and Section **RDO** (`sections/record_defaults.py`, three
  checks) report on their PASS lines what they ran. Ten committed seeds put
  both rules in CI's replay: 7 `nesting__`, including the ACCEPTING depth
  256, since a limit set too low is as wrong as none, and 3
  `non_canonical_unclassified__present_default_*`. `rule_token_seeds`'
  census excludes the `nesting__` prefix through one constant per language
  (Rust's `SEED_PREFIX`, shared by two test binaries via `#[path]`, and
  Python's `NESTING_SEED_PREFIX`).

**It runs in CI as the `clean-room conformance` job, and until #546 it did not.** This paragraph used to say the property was "enforced every CI run", which was false: no workflow invoked the script, and its only in-tree invocation — `core/tests/differential_replay.rs` — is `#![cfg(feature = "differential-replay")]`, off by default and, at the time, never enabled in `test.yml` (a step enables it there since #647, which does not change this paragraph's history: that step postdates #546, and it invokes `conformance.py`'s replay mode (one `--diff-replay-serve` worker since #655, one process per corpus input before) rather than running its section suite, so it would not have caught the `pqcrypto` break either — nothing on the `--diff-replay` path calls `ml_dsa_65_verify` — state it as the IMPORT CLOSURE it is, `diff_replay.py` importing only `codec/*` plus `rejection` and no `codec/` module reaching `derivations.hybrid_verify`, rather than as "reachable only from `sections/`", which is false: the function lives in `derivations.py` and both `wire/card.py` and `wire/golden_vault_verify.py` import it, neither under `sections/` (#656 review)). The cost of that gap is on the record: `conformance.py` pinned `pqcrypto>=0.3` unbounded, 1.0.0 changed `ml_dsa_65.verify` from returning a bool to **raising** on failure, and every ML-DSA-65 check reported "rejected" — including the golden vault's genuinely valid contact card — on `main`, undetected, until someone ran the script by hand. Fail-closed, so nothing was wrongly accepted, but the gate was non-functional. **The job now BLOCKS**, which this paragraph denied until the #599 review measured it: `clean-room conformance` is one of the 25 required contexts in `main`'s `protect_main` ruleset (`gh api repos/hherb/secretary/rules/branches/main`). The sentence "the job is not in `main`'s `protect_main` ruleset until added there by name, so it runs without blocking" outlived its fact — and a stale claim in this direction is not harmless, because it gets a real gate discounted when someone weighs whether a Python-side-only pin is enough. Since #550 every PEP 723 dep is upper-bounded at the next major past what uv resolved then (`cryptography<52`, `pynacl<2`, `argon2-cffi<26`, `blake3<2`, `cbor2<7`, beside `pqcrypto<1`), so a convention-changing major arrives only through a deliberate edit. `ed25519_verify` has the same "no exception means success" shape `ml_dsa_65_verify` had, with the failure direction INVERTED: if `Ed25519PublicKey.verify` ever returned a bool it would be fail-**open**. Section **3b** pins it as Section 3 pins ML-DSA (valid accepted, flipped signature and flipped message rejected; mutating the helper to return `True` reds 3b). Section 2 cannot stand in: its tamper cases do reach the Ed25519 check, but the ML-DSA half of the hybrid AND and the AEAD still reject the file, masking a silent Ed25519 accept. Neither helper folds an input-format error into `False` any more (`ml_dsa_65_verify`'s `TypeError`/`ValueError`, `ed25519_verify`'s wrong-length-key `ValueError`): those mean a clean-room decoder passed a malformed value, a Python bug, so they are re-raised as `RuntimeError` rather than reported as a Rust-side rejection, and Sections 3 and 3b each pin it with a wrong-length key. Every current caller checks lengths first, so the raise is reachable only through a decoder bug; since #682 `run_sections` reports it as `FAIL: <section title> (raised RuntimeError)` with the traceback on stderr, and the later sections still run, like mutation N4. #544 tracks the `pqcrypto` 1.x migration.

### Crypto layering

Each `core/src/{crypto,identity,unlock,vault}` module corresponds to a section of the spec. Hybrid constructions are intentional and live throughout:

- KEM = X25519 ⊕ ML-KEM-768 (both must work for an attacker to recover plaintext).
- Signatures = Ed25519 ∧ ML-DSA-65 (**both** must verify, AND not OR; this is checked at every signature-verification call site).
- Argon2id v1 default is m=256 MiB, t=3, p=1 (`Argon2idParams::V1_DEFAULT`); v1 floor is m=64 MiB (`V1_MIN_MEMORY_KIB`), iter ≥ 1, par ≥ 1. The floor is enforced at **vault creation** as a typed error (`UnlockError::WeakKdfParams` from `create_vault`) — `open_with_password` does NOT re-check the floor at read time (the spec does not require it). A tampered `vault.toml` still can't downgrade cost: a changed KDF param → different Master KEK → `wrap_pw` AEAD fails, and the orchestrator `open_vault` cross-checks `vault.toml [kdf]` against the signed manifest (`KdfParamsMismatch`). The floor would become load-bearing at open only if a future change-password/re-wrap flow re-derives the KEK from `vault.toml` params — that flow must route through `try_new_v1`.
- A **third, optional unlock path** exists as of ADR 0009: per-device wrap files `devices/<uuid>.wrap` (`file_kind 0x0004`) wrap the IBK under `device_kek = HKDF-SHA-256(device_secret)` (crypto-design §5a, vault-format §3a). It is additive — `identity.bundle.enc` is unchanged — and is the core foundation for B.3's Secure-Enclave/biometric key release. Folder ops live in `core/src/vault/device_slot.rs`; pure crypto in `core/src/unlock/device.rs`. The device open is also a first-class FFI **`Unlocker::DeviceSecret`** arm in `core/src/vault/orchestrators/open.rs::open_vault` (B.2, #201) — it goes through the *same* manifest verify-before-decrypt as the password/recovery paths, so the device path is never a weaker open. The FFI projection (`add_device_slot` / `open_with_device_secret` / `remove_device_slot`) lives in `ffi/secretary-ffi-bridge/src/device.rs` and is exposed on uniffi + pyo3; it surfaces 3 typed `FfiVaultError` variants (`DeviceSlotNotFound` / `WrongDeviceSecretOrCorrupt` / `DeviceUuidMismatch`) with wrong-length `device_uuid`/`device_secret` validated at the binding layer (`InvalidArgument`), since the bridge fns take `&[u8; 16]`/`&[u8; 32]`.

- **The owner's identity keys come from the AEAD-authenticated Identity Bundle, never from the vault folder (2026-09 audit, VL-1 / FF-1 / CR-1, Critical).** `contacts/<owner-uuid>.card` sits in the attacker-writable folder and is only self-signed, and the manifest's `author_fingerprint` + both signature halves sit OUTSIDE the AEAD AAD and the §8 signed range (vault-format §4.1). Until the fix, `read_and_verify_manifest` verified the manifest signature against whatever card was on disk, so a hostile cloud host could substitute a card carrying the owner's `contact_uuid` but the attacker's keys, re-sign the unchanged ciphertext under those keys, and have `open_vault` succeed — after which `owner_card` was the KEM recipient identity for every block write (three auditors reproduced plaintext recovery by execution). `read_and_verify_manifest` now requires the card's four public keys to equal `IdentityBundle`'s (`VaultError::OwnerCardKeyMismatch`, folded to `CorruptVault` in the bridge; regression `open_vault_neg.rs::open_vault_substituted_owner_card_key_mismatch_rejected`), and vault-format §4.3 step 7 states it normatively. Do not relax this to a fingerprint or uuid comparison — both are attacker-choosable.
- **Every post-open block read/re-key must go through `orchestrators/verify.rs::read_verified_block_file` (2026-09 audit, VL-2, High).** `verify_block_fingerprints` runs once at open, but the `OpenVault` handle lives for the session; a hostile host can roll `blocks/<uuid>.cbor.enc` back to an older owner-signed version afterwards, and a plain `fs::read` + `decode_block_file` in `share_block`/`revoke_block_recipient` re-encrypted and re-signed the stale bytes as current — laundering the rollback into a fresh manifest signature and breaking the equal-clock invariant `repair_vault` relies on. The helper binds the bytes to the manifest's committed BLAKE3 fingerprint (`BlockFingerprintMismatch`); the bridge's `decrypt_block_plaintext` (read + every edit primitive) does the same. Regression: `share_block.rs::share_block_rejects_post_open_block_rollback`. A new reader that does its own `fs::read` reopens the hole.
- **Every manifest writer working from an open session must call `session_state.rs::ensure_manifest_unchanged_on_disk` before its first file write (#101).** That is every `OpenVault`-taking writer, plus `repair_vault`, which takes an `Unlocker` and checks against the manifest it has just read. The handle lives for the session, so another open or the cloud client can write a newer manifest underneath it; a writer that re-signs from the stale handle silently reverts that write. The guard requires `manifest.cbor.enc` to be byte-identical to the envelope the session last loaded or wrote (`VaultError::ManifestChangedOnDisk`, `VaultChangedOnDisk` over the FFI). It runs before the first file write, not inside `resign_and_write_manifest`, because `save_block` writes its block file first. Any handle refresh (the bridge's `sync/session.rs`: `refresh_manifest` and the two `*_with_session` sync paths) must check the disk against this device's §10 rollback baseline whenever one exists, or the refresh adopts a rolled-back manifest that the next write then re-signs. The two `*_with_session` paths always pass one (the post-pass clock, which equals the disk clock the pass accepted or wrote; a `SilentMerge` writes its merge since #730); `refresh_manifest` passes the persisted sync state, which is `None` only when no state exists yet, and it fails closed on a state it cannot read. Today it is called by the five writers in `orchestrators/` (`save_block`, `share_block`, `revoke_block_recipient`, `trash_block`, `restore_block`), the two purge commits in `purge.rs`, and `repair_vault`. A new writer that skips the guard reopens #101's silent revert.
- **The browser host's only secret source is dev-only and feature-gated (2026-09 audit, BR-1, High).** `DevFileSecretSource` (device secret from a cleartext hex file) compiles only under `browser/secretary-browser-host`'s `dev-secret-source` feature, enabled for tests through a self dev-dependency (the bridge's `test-support` placement pattern); `cargo build --release` produces a host that fails closed as not-enrollable (`ConfigError::SecretSourceUnavailable`) and no `secretary-browser-enroll` binary. The origin matcher additionally gates `registrable_domain` on `psl::Suffix::is_known()` (BR-2/BR-4): the PSL `*` rule made `1.2.3.4`/`5.6.3.4` and siblings under an unknown TLD "the same site". The KAT is 28 vectors.

- **iOS device unlock (B.3)** lives in `ios/`: a pure, FFI-free `SecretaryDeviceUnlock` package (`DeviceUnlockCoordinator` over `VaultDeviceSlotPort` / `DeviceSecretEnclave` / `DeviceEnrollmentMetadataStore`, typed `DeviceUnlockError`) host-tested via `swift test`, plus iOS adapters in `SecretaryKit/DeviceUnlock/` (the real uniffi port, the non-exportable Secure-Enclave P-256 conformer behind a biometric `SecAccessControl`, Keychain metadata). The SE conformer is compile-verified on the simulator with a fake enclave; **real Face ID release was proven on an iPhone 13 Pro Max (#202 ✅, 2026-06-11)** via the SwiftUI walking-skeleton app (`ios/SecretaryApp/`, an XcodeGen target over a host-tested `DeviceUnlockViewModel` in `SecretaryDeviceUnlock`'s `SecretaryDeviceUnlockUI` product). On-device, the `SecKeyCreateDecryptedData`-triggered biometric eval funnels cancel/non-match into `LAError.userCancel` (not `NSOSStatusErrorDomain`), and no failure mislabels as `wrappedSecretCorrupt`. The coordinator's `unlock` funnels through the same B.2 `open_with_device_secret` (hence the same manifest verify-before-decrypt) — it is not a weaker open. **iOS app-bundle gotcha:** a bundled folder literally named `Resources/` breaks on-device codesign ("code object is not signed at all"); `ios/SecretaryApp/` stages its demo vault under `Fixtures/` instead.

Whenever you touch a verification or KDF site, preserve the "both halves" property. Past review feedback caught a near-miss where ML-DSA verification failures were being swallowed at the call site; security-critical code reviews must prove enforcement, not assume it.

### CRDT merge: vector clocks + record-level death clock

`core/src/vault/conflict/` is the merge layer. The non-obvious bit is `tombstoned_at_ms` — a record-level death clock that closes the associativity gap that naive tombstone-on-tie semantics leave open. Four `proptest` properties (commutativity, associativity, idempotence, well-formedness) hold over the full record domain, including arbitrary tombstone-and-resurrection histories and arbitrary `unknown` keys. The Python clean-room equivalent lives in `conformance_lib/merge/records.py` as `py_merge_record` / `py_merge_unknown_map` (#593; it was `conformance.py` before the split).

If a CRDT change requires the proptests to weaken, that's a design problem. Push back; don't relax the property.

**A sync merge ticks the merging device (#744), and the manifest tick is the LAST change to the commit's clock.** `prepare_merge` takes the merging device (this device's per-vault UUID: the one an app's block writes tick, or the CLI's `<state-dir>/<vault>.device`) and carries it on `DraftMerge`; `commit_with_decisions` adds its `+1` to the manifest clock after any caller fold into `post_merge_clock` (the CLI's `commit_merge` folds in the prior highest-seen clock). Ticking inside `prepare_merge` instead would let that fold swallow the tick whenever the prior clock is ahead on this device's own entry, which `cli/tests/pipeline_integration.rs::run_one_ticks_the_merging_device_after_folding_the_prior_clock` pins. Never pass `user_uuid` as the merging device: it is one per owner, not per device.

**A live write to a record that was ever tombstoned goes through `vault/conflict/live_write.rs` (#769, #1008).** It has to be clocked past the death clock (which is the deleting device's wall clock, so a raw `now_ms` can be behind it) and re-clock the fields the death clock covers, or the next merge drops the fields or the whole record with no error. The staleness filter, the bridge's restore and edit paths and the sync commit's `KeepLocal` share that one copy. Never write a vetoed record's `local_state` back verbatim, and never over a merged record that is already live. `prepare_merge` raises no veto for one (#763): the newer edit has already beaten the tombstone, so both answers would leave it live. The veto reads a tombstone's death clock through the merge's own `clamp_death_clock` (its `last_mod_ms`), never the raw `tombstoned_at_ms` (#1026): record decode does not check that the two are equal, and a veto on the raw value let a foreign writer's tombstone delete a record without asking.

**An edit that beats a deletion keeps its whole record through `sync/prepare/whole_record.rs`, never by loosening the staleness filter (#1028).** The filter drops every field the edit did not touch, and it has to: it is what makes `merge_record` associative. `restore_dropped_fields` puts them back after a concurrent fold, clocked one past the death clock. A later clock (the edit's own, or `now_ms`) would let the old value beat a real edit another device made after the deletion. An adopting fold must not call it: the adopted plaintext has to stay as it is under its copy's clock.

**The bridge's implicit sync-state dir is `state_dir::platform_state_dir()`, never `default_state_dir()` directly (#746).** Every bridge function without an explicit `state_dir` resolves it there: the opens' §10 check, repair and its preview, every sync pass (password and `*_with_session`), `refresh_manifest`, `sync_status` and the reset. Android's app keeps state in `filesDir/sync-state`, which `dirs::data_dir()` never names, so `MainActivity.onCreate` calls `set_platform_state_dir` before any open (the iOS and macOS apps install their own dir the same way); until #746 the open check read a directory Android never wrote, and §10 was off at open there. The first READ fixes the value too, so a set that comes after an open fails instead of silently disagreeing. A new bridge path that calls `secretary_cli::state::default_state_dir()` itself reopens that gap on Android, and `state_dir.rs`'s `no_bridge_path_reads_the_dirs_default_directly` reds. The only way past a refused open is the user-confirmed `reset_sync_state_and_open_with_password` (password only, by design), which overwrites the baseline with the clock it just verified rather than deleting it, so §10 stays armed until the next sync.

**An open refuses when the §10 baseline exists but cannot be used (#753).** `enforce_rollback_resistance_in` used to skip the check when `<vault_uuid>.state.cbor` was undecodable, unreadable or belonged to another vault, so the protection was off with no message for as long as the file stayed bad (every sync fails on it too). Only an ABSENT file means "first time on this device". The refusal reuses `SyncStateCorrupt` / `SyncStateVaultMismatch`, an unreadable file folding to the first, because the clients offer the reset on those two and on `RollbackDetected`: an open that refused with anything else would leave the user with no way in. The reset renames a new file into place, so it cannot help when the state dir itself is inaccessible; the open still refuses then, and the reset fails as `SyncFailed`. All three public opens are pinned by `ffi/secretary-ffi-bridge/tests/platform_state_dir.rs`.

### Crash recovery: repair_vault and the equal-clock invariant (#350)

`core/src/vault/repair.rs` holds the crash-recovery layer: an open-time best-effort sweep completing interrupted trash renames (`trash_block` is **manifest-first** — the signed-manifest write is the commit point; the physical `blocks/ → trash/` move is best-effort), and `repair_vault`, which adopts crash-residue blocks whose fingerprint mismatches the manifest, behind hard gates (hybrid verify ∧ header binding ∧ clock freshness, all-or-nothing). The non-obvious, load-bearing invariant: **equal block clock ⇒ identical plaintext**. Content writes (`save_block`) tick the block vector clock; re-keys (`share_block` / `revoke_block_recipient` via `rewrite_block_with_recipients`) re-encrypt the *unchanged* plaintext and preserve the clock. `repair_vault` therefore refuses to adopt any recipient **widening** regardless of clock relation (fail-closed — re-granting access is never automatic): a legitimate crashed `save_block` re-encrypts to the *existing* recipient set so its `IncomingDominates` residue never adds a recipient, and a crashed re-key lands as `Equal` where only a strict-subset reduction is adopted. This guard is relation-independent on purpose — an earlier Equal-only version left the `IncomingDominates` arm able to re-grant a clock-invisible revoke via a planted owner-signed content-save. Soundness of the Equal tier rests on the equal-clock invariant; it holds *only while* that invariant holds. If you ever make a clock-preserving path mutate the plaintext, you MUST tick the block clock instead (guard comments at `rewrite_block_with_recipients`; normative in vault-format.md §6.5.1). Wall-clock `last_mod_ms` must never be used as a freshness signal — it has no monotonicity guarantee, and a timestamp-gated variant was demonstrated exploitable (revoked-recipient re-grant) during the #350 review.

### The manifest module, and what its canonical-input check does not catch

`core/src/vault/manifest/` is a **directory module** (#564) — `manifest.rs`
was 4273 lines and is gone. Any `core/src/vault/manifest.rs:NNN` citation you
find in a doc predates the split and is stale. **Watch for the near-miss:**
`ffi/secretary-ffi-bridge/src/vault/manifest.rs` is a DIFFERENT file that
still exists, and citations to it are valid — only ones resolving under
`core/src/` are stale.

**`decode_manifest`'s first statement is a byte-level well-formedness walk,
since #666.** `crate::vault::canonical::walk_first_item_checked` — the one
helper `record::decode` (#641) and `block::decode_plaintext` (#666) now also
call — runs before `from_secret_reader` touches the bytes at all, ahead even
of `reject_floats_and_tags`. It closes three cross-language divergences that
were in the NEVER-tolerated `malformed_cbor` class (`undefined`, the
two-byte simple form, a nested indefinite chunk) — plus, on the PYTHON side
and unclaimed until the PR #689 review measured it, the same three shapes
wrapped in an INDEFINITE container, where `_check_canonical_item` raises
rule 2 on the indefinite head as its first statement and so never reached
its own UTF-8 or simple-value check. The sharpest of those is an
indefinite text string whose two chunks split one UTF-8 sequence: `ciborium`
has always rejected it as `malformed_cbor`, this reader answered
`rule2_indefinite_length`, and the pair is never tolerated. Committed as
`manifest_body/wellformed__indef_text_split_utf8.bin`. It also gives
`docs/vault-format.md` §4.2's well-formedness precondition its precedence on
this path: a body that is not well-formed is reported as that, whatever
else it also breaks — including a rule-4 tag or float earlier in byte order,
which the walk PARKS rather than reporting eagerly (`core/src/cbor/well_formed.rs`).
See "Nesting depth and record default omission" below for the bignum edge
this closed on the manifest path specifically.

**Duplicate-key and missing-field rejection is a TYPE invariant, not an
idiom (#589).** RFC 8949 §5.4's no-repeated-key rule and §4.2's
required-key list were enforced by 31 hand-copied
`if slot.is_some() { return Err(DuplicateKey { .. }) }` guards and 26
`.ok_or(MissingField { .. })` calls across the five manifest maps (#568
for the top level, #573 for the four nested parsers). Nothing about
`Option<T>` forced either: a new match arm writing
`slot = Some(take_u64(..)?)` compiled cleanly and silently last-won.
`decode/slot.rs`'s `Once<T>` and `UnknownBag` hold private fields, so a
parser **cannot** fill a slot except through `Once::set`, and
`DuplicateKey` / `MissingField` are now each constructed **exactly once**
in the whole decoder. Four things about it:

- **State the privacy scope exactly.** Rust privacy is module-SUBTREE
  scoped, so a DESCENDANT of `slot` could write `Once(Some(v))` and
  bypass `set` — only `tests` is declared there, and it is
  `#[cfg(test)]`. The parsers the type constrains are SIBLINGS, and for
  them the invariant is absolute. #515 made the same distinction about
  `Detail`'s private field and gave it guard rule E6; that field is a
  security boundary, this one is a correctness invariant on an
  already-trusted decoder, so the note is the control.
- **The macro objection that kept the guards inline is satisfied, not
  traded away.** #575 declined to factor them into a `macro_rules!`
  because every hygiene guard in this repo reads TEXT, not expanded
  macros, so an error construction inside a macro body is invisible to
  any future rule that inspects one. A function body is ordinary text —
  the greppable-construction property is strictly better at 1 site than
  at 31.
- **`Once::set` takes a CLOSURE, and that is the observable contract.**
  The hand-copied guards checked `slot.is_some()` *before* parsing the
  second value, so a duplicate key whose second copy is malformed
  reported `DuplicateKey`, not `WrongType`. An eager `set(field, index,
  take_u64(v, KEY)?)` reverses that for a v1-frozen decoder — and **no
  test in the tree could see it**, because every duplicate fixture
  repeats a well-typed pair. Two new regressions pin it at both levels
  (`a_duplicate_key_outranks_a_malformed_second_copy` and its
  `top_level_` twin); the eager mutation reds exactly those two plus the
  unit test, and leaves all eight pre-existing duplicate-key tests
  GREEN. Say "duplicate-key", not "`rejects_every_duplicate_key`": the
  count of eight is right (the four `*_rejects_every_duplicate_key`
  sweeps, the two `*_rejects_duplicate_unknown_key_without_naming_it`,
  and the two `a_manifest_with_a_repeated_*_is_rejected`) but only four
  carry that name. `UnknownBag::insert` deliberately stays EAGER — there the
  pre-existing ordering runs `value_to_unknown` first, and `decode/mod.rs`
  documents that as unobservable.
- **The `unknown`-subtree residual is untouched.** No duplicate-key check
  looks *inside* an `UnknownValue`, at any level, and that is deliberate
  (crypto-design §6.2 rules 1 and 5 are scoped to material the reader
  interprets). `UnknownBag` rejects a repeat of the bag's OWN key and says
  nothing about the subtree hanging off it.

A side effect worth recording because it closes a tracked issue:
`decode/entries.rs` went from **524 lines to 362**, which is what **#582**
asked for.

**The `require` half was swept only in the review round, and the asymmetry
is worth remembering rather than the fix.** The argument above — once the
arms share one implementation the `KEY_*` constant is the only per-arm
thing left, so only a sweep can pin it — was made for `Once::set`, tested
at all 28 arms, and *not* made for `Once::require`. The tree held exactly
ONE assertion on a manifest `MissingField` name
(`rejects_missing_required_field_vault_uuid`, covering `vault_uuid`)
against 26 `require` sites, and that gap pre-dated #589 rather than being
introduced by it. Two sweeps now cover all 26 —
`a_manifest_missing_any_required_key_names_that_key` (9 top-level) and
`every_nested_parser_names_the_required_key_it_is_missing` (17 nested) —
each mutation-proven by pointing one arm's `require` at a neighbouring
`KEY_*`, which reds exactly one test. `a_trash_entry_missing_an_optional_key_still_parses`
is their mirror: it pins that §4.2's two optional keys take
`into_option`, which is otherwise enforced only by `TrashEntry`'s own
field types and would stop holding the day a required field is declared
`Option<T>`. **Generalise it**: when a hand-copied idiom becomes a shared
implementation, every argument for sweeping one direction applies to the
other, and the reviewer who checks only the direction the author tested
finds nothing.

`decode_manifest` re-encodes the parsed `Manifest` and requires a
byte-identical match against its input (#572), which is what `record::decode`
and `block::decode_plaintext` already did. **At this layer the check is
strictly stronger than at those two**, and deliberately so: `encode_manifest`
sorts five arrays on output (`vector_clock`, `blocks`, `trash`, per-block
`recipients`, per-block `vector_clock_summary`), so an array that arrives out
of sort order is rejected too. That is a wider rejection surface than "canonical
CBOR", on the path *every vault open* takes.

**Its rejection now says which rule and where (#590).**
`ManifestError::NonCanonicalEncoding` was fieldless, and its message named
four candidate causes with "e.g." — on that same every-open path, for the
reader most likely to hit it. It now carries a fieldless
`NonCanonicalCause` (`core/src/vault/manifest/cause.rs`) plus the byte
offset of the first divergence. Three things about it are load-bearing:

- **The cause is ADVISORY; the byte comparison is the verdict.**
  `classify_non_canonical` (`manifest/decode/classify.rs`) runs only once
  the comparison has already decided to reject, so even a wrong cause
  changes a diagnostic and never an acceptance. Do not promote it into the
  decision.
- **Advisory does NOT mean positional, and the first version's mistake was
  exactly that.** It read the CBOR head at the first differing byte. That
  is unsound whenever the divergence lands inside a string payload — which
  is where map-key disorder always puts it — so an ordinary character in a
  key (`_` = `0x5F`, `8` = `0x38`, `x` = `0x78`) was read as an
  indefinite-length or non-shortest-form head. `Manifest::unknown` keys are
  **wire data**, so a peer could choose which wrong cause a v1 client
  printed, for a body violating a different rule entirely — strictly worse
  than the message it replaced, which at least listed "key disorder" among
  its four candidates. Every arm is now **decisive**: `ArraySortOrder` off
  the parsed `Manifest`, `IndefiniteLength` / `NonShortestForm` off
  `find_encoding_violation`, an iterative walk of the whole body that skips
  string payloads by their declared length. `ArraySortOrder` still runs
  first, now only because it is cheaper and likelier. Pinned by
  `a_peer_cannot_choose_the_reported_cause_through_unknown_key_names` and
  `a_divergence_landing_on_a_payload_byte_is_unclassified`, both
  mutation-proven against the positional version, and cross-language
  since #624 by the canonicality corpus's `keyorder__payload_byte` row,
  the only one whose divergence lands inside a key payload (the four map
  reversals diverge on a key head, which a positional reading also calls
  `Unclassified`). `manifest_canonicality_kat_helpers/positional.rs`
  pins that split against a reimplementation of the positional rule.
- **`Unclassified` is a real outcome, not a bug.** Map-key disorder
  re-encodes to different bytes while every individual head stays
  canonical, so there is nothing in the body to find. Naming a cause there
  would make the diagnostic worse than silence;
  `decode_manifest_rejects_a_non_canonical_body` asserts the honest answer
  so a future "improvement" that guesses reds.

The `thiserror` derive on `NonCanonicalCause` is **not cosmetic**: the
payload guard credits an enum carrying `#[error(...)]` in its body as
data-free by recursion (tier 2 of `is_data_free`), so the variant needed no
allowlist row and no `DATA_FREE_TYPES` entry — which a plain fieldless
enum WOULD have needed, and which is what `CborFault`, a plain struct, did
need. The `at` offset is the same deliberate length-oracle disclosure
`CborFault::offset` already documents. `manifest_canonicality_kat_replays`
asserts a cause for each rejecting row that reaches the re-encode, and pins
the split by count. **Both numbers have moved four times — re-measure, do
not quote.** At #590 it was 6 caused / 3 uncaused out of 21 rows; #613 made
it 17 / 3 out of 32, #623's tail swaps 24 / 3 out of 39, and #624's
payload-key swap **25 / 3 out of 40**. What is stable is the RULE: the `rule4_float` rows are
the only pre-re-encode rejections, caught earlier by `reject_floats_and_tags`
and deliberately given no cause — that negative is the whole point of the
`FloatWalk` arm, and it is three rows because there are three nesting
levels.

**Since #604 the expectation lives in the FIXTURE, not in the Rust test,
and both languages read it.** `manifest_canonicality_kat.json` carries an
`expect_cause` column — one of the four `NonCanonicalCause` spellings on
each row that reaches the re-encode, `null` on the three `rule4_float`
ones — and
`assert_rejection_mechanism` reads it instead of matching on the label
suffix, so the Rust test is a CONSUMER of the contract rather than its sole
author. Several things about it, and the count is deliberately not written
out — it has been wrong twice:

- **The corpus reached two of the four cause variants; #613 closed that,
  and the shape of the fix is the point.** `ArraySortOrder` and
  `Unclassified` need bodies that are not `unknown`-subtree splices,
  which is the only thing the generator built — so they could not be an
  eighth `Shape`, and the corpus became TWO FAMILIES. `cases.rs` yields
  one `all_cases()` list over `Case::{Splice, Mutate}`: the untouched
  `Level::ALL x SHAPES` product, plus **11** whole-body reorderings of the
  same `Level::Top` baseline (7 `arraysort__*`; 4 `keyorder__*` at top /
  `kdf_params` / `blocks[0]` / `trash[0]`). 21 → 32 rows, 27 → 38 seeds;
  the 21 existing rows and every existing seed are byte-identical, which
  is the evidence the change is additive.
  **SEVEN array rows for five arrays, because the two NESTED ones are
  planted at `blocks[0]` AND `blocks[1]`.** The review round measured that
  a corpus planting only at the first block leaves a reader scoped there
  fully conformant, in BOTH languages: narrowing Rust's
  `classify::arrays_are_sorted` to `.take(1)` left the entire workspace
  green, and narrowing the Python reader's nested sort check to `blocks[0]`
  left all 26 `conformance.py` sections green. It is the exact mirror of
  the defect #608's review fixed for the uniqueness corpus — whose
  fixtures plant at `blocks[1]` — and the sortedness twin had never had
  the same treatment. Both mutations now red. `Mutation::ReverseArray`
  therefore takes a closed `SortedArray` enum carrying a block INDEX, not
  a `(&str, Option<&str>)` key pair, and every mutation label is DERIVED
  from it, so a row whose label disagrees with what it reverses is
  unconstructible (it was representable, and invisible to both languages).
  Four map positions rather than one because they are four different
  parsers on the RUST side — Python has three, `_decode_manifest_entry_map`
  serving both entry maps, so do not write "on both sides".
  **The array-LENGTH half of #608's lesson was #623, closed.** Every one
  of the five arrays in `base_manifest` held exactly TWO elements, so a
  full adjacent scan and a first-pair check were the same function —
  measured: a reader checking only `ids[:2]` left all 26 sections green.
  Every array now holds THREE, which rewrote all 32 existing bodies and
  their seeds (the additivity evidence above was spent there, on purpose),
  and reversal alone was not enough, since reversing three elements still
  disturbs the first pair. So the corpus gained seven `arraysort__*_tail`
  rows at the same seven positions, swapping the LAST pair
  (`Mutation::SwapTail`; 32 → 39 rows, 17 → 24 caused rejects), and
  Section MAS a tail-swap row per array. Mutation-proven with the harness:
  Python's `_check_sorted_and_distinct` reading `ids[:2]` reds Sections
  MAS, MCK and MCC, and Rust's `classify::arrays_are_sorted` reading
  `blocks.iter().take(2)` reds `manifest_canonicality_kat_replays` and
  `a_tail_swap_leaves_the_first_pair_sorted_and_is_still_rejected`.
  **The `causes_seen` assertion is still DEFENCE IN DEPTH**, and its own
  comment now says so after an intermediate draft claimed otherwise and
  was measured false: dropping mutation rows trips the
  `rows.len() == cases.len()` assertion first, and regenerating past that
  trips `want_re_encode == 25` (17 until #623, 24 until #624). What IS measured is that the comparison
  is live (a duplicated `ALL_CAUSES` entry reds it, and shortening the
  array is a compile error). The direction it exists for — a FIFTH
  `NonCanonicalCause` with no corpus row — needs a real variant to
  exercise. Its Python counterpart IS mutation-proven, because a table entry
  can be added without adding a Rust enum variant — but only since the
  review round, and the reason is worth keeping. It compared
  `discriminators_seen` against `_CAUSE_EXPECTATION`'s VALUES, and that
  table is MANY-TO-ONE, so a new cause whose discriminator collided with an
  existing entry was declared covered with no corpus row at all (measured:
  `"SomeFutureCause": RuleNumber(2)` PASSED; a unique `RuleNumber(9)`
  correctly red). The realistic next variant is precisely a collision — a
  refinement of an existing cause that a byte-retaining reader detects as
  the same §6.2 rule. The floor is now PER-CAUSE, with a separate
  injectivity check standing in for Rust's `cause_names_are_distinct`.
- **The fixture is cross-checked against the `SHAPES` table it was
  generated from**, so a hand-edited `expect_cause` reds rather than
  silently becoming the new contract. Without it the fixture would be
  self-certifying and both languages would agree with the edit.
- **The generator asserts the cause; it does not record it.** It routes
  through the same `assert_rejection_mechanism` the replay uses, so the
  two cannot drift onto two readings of one column, and a wrong `SHAPES`
  entry panics with the fixture AND the seeds left untouched (verified by
  execution). Both halves of that sentence needed the #614 review: the
  seed write sat INSIDE the per-shape loop while the JSON was written
  after it, so a mid-loop panic left the two outputs disagreeing and
  "fixture left untouched" was true of the JSON only. Both are now
  buffered and written after every pair has been asserted. The cause
  assertion also sat behind `if let Err(..)`, so the one combination it
  could not see — an ACCEPTING shape carrying a cause — was written
  straight into the fixture; `Shape` now carries a single
  `Verdict::{Accept, RejectAtReEncode(cause), RejectBeforeReEncode}`
  which makes that unrepresentable, the same move #608's review made on
  the uniqueness corpus's `Case` (now in
  `manifest_uniqueness_kat_helpers/cases.rs`, #612) and for the same
  reason.
- **The replay binds a row's BYTES to its LABEL (#614 review), and
  before that the corpus's own premise was unpinned.** Every other
  assertion is derived from the label or the columns, so the body was
  unconstrained: replacing all six `block__`/`trash__` rejecting bodies
  with their `top__` counterparts left the Rust replay AND all 26
  `conformance.py` sections GREEN — a corpus whose stated premise is
  "7 shapes x 3 levels" silently collapsed to one level while reporting
  PASS (measured, both directions). `generate::body_for` is now the
  single implementation of the splice, used by the generator and by the
  replay's rebuild-and-compare, so the bytes a row is checked against
  cannot drift from the bytes that produced it. Section MCC gained the
  Python counterpart: a label floor requiring a full `<level>__<shape>`
  product, without which 21 rows drawn from one nesting level passed.
- **The two implementations agree on the RULE, not the mechanism, and the
  asymmetry is normative rather than incidental.** Rust reaches rules 2
  and 3 through the re-encode plus #590's classifier; `conformance.py`'s
  byte-retaining reader reaches them directly in `_check_canonical_item`.
  vault-format §6.3.2 requires exactly that ("a byte-retaining reader
  reproduces its input unconditionally … and it must therefore check
  crypto-design §6.2 rules 2, 3, 4 and 6 itself"). Rule 4 is not asymmetric
  at all: §4.2 says **every** reader enforces it by a separate whole-body
  walk, so a `null` cause and "§6.2 rule 4" are one statement seen from
  two sides. Section MCC discriminates on a typed `NonCanonicalItem.rule`
  attribute, never on message text — the substring trap #608's review
  found on this corpus family's encoder side. That attribute is
  read-only and the type round-trips through `copy`/`pickle`: the
  default `BaseException.__reduce__` returns `(cls, self.args)`, and
  `args` here is the one COMPOSED message, so without an explicit
  `__reduce__` any exception whose `__init__` takes more than that
  message cannot be reconstructed (#614 review).
- **The rule NUMBERS follow vault-format §4.2's table, not
  crypto-design §6.2's prose, and the two genuinely differ on the point
  this scanner raises most.** §6.2 rule 4 reads "No tags, no floats, **no
  indefinite-length items**", so by §6.2's own text an indefinite item
  violates rules 2 AND 4; §4.2's table row 4 is spelled "no tags, no
  floats" and leaves indefinite lengths to row 2. Both `scanner.py` and
  `_CAUSE_EXPECTATION` say so in source, because without it a clean-room
  implementer reading §6.2 literally would classify an indefinite item
  as rule 4 and Section MCC would report a divergence against a
  CONFORMANT reader — on the section whose entire audience is that
  implementer (#614 review).
- **Since #613 that table has TWO KINDS of entry, and the second one is
  not a rule number.** `_CAUSE_TO_RULE` is now `_CAUSE_EXPECTATION`,
  holding `RuleNumber(n)` or `ExceptionKind(cls)`. Neither new cause maps
  to a §6.2 numbered rule — §6.2 says nothing about array elements, and
  `Unclassified` is usually §6.2 rule 1, which `_check_canonical_item`
  deliberately never checks — so inventing numbers would make this reader
  disagree with a conformant implementation over rules neither document
  assigns. `manifest_decode.py` gained two structured discriminators for
  them, `ArraySortOrderViolation` and `NonCanonicalBody`: `ValueError`
  subclasses (so `_REJECTION_EXCEPTIONS` and `diff_replay.py`'s
  reject-vs-error split are untouched) with **no custom `__init__`** —
  their IDENTITY is the whole discriminator, so the default
  `BaseException.__reduce__` round-trips, which is exactly why
  `NonCanonicalItem`, carrying a rule number, needs an explicit one.
  **The sort/repeat asymmetry inside `_check_sorted_and_distinct` is
  load-bearing:** the SORT branch raises the new type, the REPEAT branch
  stays a plain `ValueError` because Section MUQ discriminates that one
  by a message fragment naming the repeated id. Collapsing the two onto
  one type would let a sortedness-only reader satisfy MUQ — the exact
  #594 divergence.
- **`ArraySortOrder` is the same rule-not-mechanism asymmetry one layer
  up.** Rust classifies it off the PARSED `Manifest`
  (`classify::arrays_are_sorted`) after the re-encode has already decided
  to reject; the byte-retaining reader re-emits its input unconditionally,
  so its re-encode can never see array disorder and it checks the
  discipline directly, BEFORE that comparison. Measured, not argued:
  deleting the Rust classifier's `ArraySortOrder` arm reds **five** Rust
  tests — three in `--lib`
  (`array_order_outranks_an_encoding_violation`,
  `every_array_sort_discipline_is_rejected_out_of_order_on_decode`,
  `non_canonical_shapes_are_each_rejected`) and two in
  `--test manifest_canonicality_kat` — and leaves all 26 `conformance.py`
  sections green. It said "two" until the review round re-measured: that
  figure was the INTEGRATION binary's subtotal, written as a claim about
  "Rust tests". A mutation scoped to one cargo target reports one target's
  answer, which is the mirror of the `--lib`/`--test` filter trap recorded
  above. The load-bearing half is the second clause — Python staying green
  is what makes the two mechanisms independent.
- **The corpus's label set is declared ONCE for its two readers**, in
  `sections/manifest_canonicality_corpus.py`, so MCK and MCC cannot drift
  onto two ideas of which rows the fixture holds. It defines no
  `section*` driver, so Section REG discovers it and reports the full count
  (26/26 at #613; 27/27 after #587's Section MSN; 28/28 after #618's Section
  MPR; 29/29 after #634's Section RTV; 30/30 after #655's Section DRS; 32/32
  after #641 added Sections RTS and WF; 33/33 after #669 added Section VT;
  35/35 after #667 and #670 added Sections NDL and RDO; 36/36 after #76
  added Section SK; 37/37 after #550 added Section 3b; 38/38 after #553
  added Section DK; **39/39** since #682 added Section SX).

**WHICH rule a rejecting reader names is now normative, and getting there
found a live divergence (#618).** A body can break several rules at once;
both implementations reject it either way, so this is interoperability,
not safety. vault-format §4.2 now fixes two orderings and deliberately
refuses to fix a third. Four things about it:

- **Rule 4 outranks the repeated-key rule and the checks below it, and
  that half was genuinely broken.** Since #646 that includes §6.2 rules
  1-3: §4.2 used to say rule 4 outranked them in ordering 1 and leave
  them unordered against it one paragraph later, and #646 settled it for
  rule 4, which both readers already did.
  `decode_manifest` runs `reject_floats_and_tags` over the whole tree at
  `decode/mod.rs:131`, six lines before `parse_manifest_map`, so a float or
  tag anywhere wins. `conformance.py` checked rule 4 **per value inside its
  entry loop**, which the duplicate check pre-empts — so for a repeated key
  whose second copy was a float, Rust said rule 4 and Python said "duplicate".
  Closed by `codec/scanner.py`'s new `reject_floats_and_tags`, built on a
  `_scan_item` **visitor** rather than a second copy of that traversal.
- **A repeated key outranks the type checks on its own value**, and a reader
  must report it *without interpreting the second copy* — #589's `Once::set`
  closure, restated as a spec obligation. Python agreed only BY
  CONSTRUCTION (`_validate_manifest_shape` runs after the entry loop); it is
  now pinned.
- **§6.2 rules 1-3 are UNSPECIFIED against ordering 2 (not against rule 4,
  since #646), and that is architectural.** A normalising reader can only see them at the §4.3 step-4
  re-encode — after interpretation; a byte-retaining reader must see them
  during its scan — before it. Measured: one body, Rust says the repeat,
  Python says rule 3, both conformant. Rule 4 escapes this only because
  NEITHER design gets it from the re-encode, so both can be made to walk
  first. **The generalisable test**: a rule both architectures see outside
  the re-encode can be ordered; one only a byte-retaining reader sees early
  cannot. #621 is the same shape and its comment carries the measurement.
- **A CROSS-LANGUAGE ROW MUST NOT PIN AN UNSPECIFIED ORDER, and #618's
  first pass shipped one that did.** The pre-pass is rule 4 ONLY — widening
  it to `_check_canonical_item` (rules 2+3+4) reintroduces the divergence in
  the other direction, and left the entire verifier green when measured. To
  red that, the corpus gained a `top__non_shortest` row requiring the REPEAT
  for a body breaking rule 3 *and* rule 5. But that pairing is exactly what
  the bullet above says has two correct answers: a conformant byte-retaining
  reader reports rule 3 and failed the row. Measured both ways — the widened
  reader reds precisely that row, 25 others green. **The scope is a property
  of one implementation, not of `docs/`**, so it belongs in a local
  assertion: Section **CS** now calls `reject_floats_and_tags` directly and
  requires it to return cleanly for a rule-2 or rule-3 body, and to reject
  tags and floats — including in a map KEY position, which nothing pinned
  before. That is a sharper pin than the row and claims nothing of anyone
  else's reader. **Generalise it:** before adding a corpus row, check that
  `docs/` actually requires its answer of every conformant reader; a row is
  the wrong instrument for an invariant only your own implementation owes.

The corpus is **31 rows over seven levels and six maps** (`Top` and
`TopVersion` are the same map, differing only in the key they repeat),
replayed by `core/tests/manifest_precedence_kat.rs` and Section **MPR**.
Numbers here have moved once already — re-measure. Four things worth knowing:

- **All THREE checks §4.2's second ordering names have a row.** `wrong_type`,
  `out_of_range` (a `u32` field given 2^40) and `bad_version`
  (`manifest_version` given 7). #618's first pass enumerated the type check
  alone, leaving range and version agreeing across the two implementations
  BY CONSTRUCTION — the state the corpus exists to replace, restated one
  level down. The two extra rows sit outside the level product because each
  needs a key the other levels lack.
- **Nested repeats are planted at BOTH array ends** — `vector_clock[0]` and
  `trash[0]` against `blocks[1]` and `blocks[1].vector_clock_summary[1]`.
  Planting only in element 1 catches an element-0-scoped reader and leaves
  the `skip(1)` MIRROR conformant, which is the half #608's review actually
  measured. #618's first pass planted only at 1 while its docstring claimed
  the lesson was applied; a reader skipping element 0's duplicate check
  scored 31/31. `Level::elem` owns the assignment and
  `both_array_ends_are_planted` reds a collapse onto either end.
- **The fixture is checked against the CASE TABLE, not only against the
  decoder.** `every_row_matches_the_case_table` asserts every column against
  `Case::map_label` and the `Expectation` that `Expectation::for_case`
  derives from the table and the plant (#638). That type carries a key and
  an ordinal on `DuplicateKey` alone, so `dup_index` is null on the 14
  `rule4` rows, which carried an ordinal no reader asserted until then.
  Without the table check those methods were reachable only from the
  `#[ignore]`d generator, so no test under `cargo test` consulted the file
  that states what §4.2 requires — a decoder change plus a regenerated
  fixture would simply have become the new contract. The same assertion
  `manifest_canonicality_kat.rs` makes for `expect_cause`, and for the
  reason its comment gives.
- **The `map` column is Python-only, the mirror of `dup_index` being
  Rust-only.** `ManifestError::DuplicateKey` carries no map name, so the Rust
  replay checks that column against the table and never against a verdict;
  Section MPR asserts it against `DuplicateMapKey.label`. It exists because
  `_LEVEL_KEYS` is MANY-TO-ONE — `block`/`trash` repeat `block_uuid`,
  `vector_clock`/`block_summary` repeat `counter` — so before it, four levels
  were mutually interchangeable on the clean-room side and a `block__`↔
  `trash__` body swap needed no column edit to pass. Neither column
  identifies a level alone; the PAIR does, which
  `every_level_is_identified_by_its_map_and_key` pins.

Two structured discriminators do the work (`codec/scanner.py`'s new
`DuplicateMapKey`, beside `NonCanonicalItem` and for its reason), never
message text; MPR additionally REJECTS `ENCODER_REFUSAL_PREFIX`, so the
writer can never answer for the reader, and enforces a row-shape validator
plus a **body-distinctness floor** borrowed from
`manifest_canonicality_corpus.body_issues` — without which the reader half
passed with all 14 rule-4 bodies collapsed onto one, and passed a fixture
carrying the verbatim pre-#618 defect. A malformed row now yields a `FAIL:`
line rather than a `KeyError` out of `main()` that would skip RC, DET and
REG.
**One limit, shared with the canonicality corpus and tracked as #635:**
`vault::canonical` is `pub(crate)`, so an integration test cannot name
`CanonicalError::{FloatRejected,TagRejected}` and both corpora assert the
`ManifestError::Canonical(_)` FAMILY instead — which is why MPR's `expect`
vocabulary has one `rule4` word and not two, and why
`every_row_body_matches_the_case_its_label_names` is the SOLE Rust-side
discriminator between a float row and a tag row.

**#618 also cost a PRE-EXISTING section a detection, which is #631's
generalisation landing on the very next slice.** `reject_floats_and_tags`
runs on the manifest path ahead of the per-value `_check_canonical_item`, so
for the canonicality corpus's three `*__rule4_float` rows it now answers
where that per-value check used to. Measured: deleting
`_check_canonical_item`'s rule-4 arm reds Sections CS **and** MCC at the
merge-base, and only CS after. Nothing is unpinned tree-wide, but Section CS
is now the SOLE pin for that arm on the manifest path, and MCC's own
docstring is the only place that says so. The two rule-4 raise sites are
also now ONE shared `_reject_rule4_head`, since a masked copy is how the two
would drift unnoticed.

**WHICH rule each implementation reports is now COMPARED, not assumed (#634),
and the tolerance is DERIVED from the spec sentence, not identical to it.** `differential_replay.rs`
exists to prove the two decoders agree, and its reject-vs-reject arm was the
constant `true` — with a comment saying the comparison could be tightened "when
we standardize them". That is why #618's two live divergences and #621's third
survived it. Six things:

- **`ManifestError::rule_token()` (`manifest/token.rs`) is an EXHAUSTIVE match
  over all 35 variants** onto an 18-token `RuleToken` vocabulary (17 until
  #641 added `UnknownField` — a key not in the schema, on a decoder with no
  forward-compat `unknown` bag; today's sole producer is `CardError::UnknownField`),
  so a new variant cannot be added without classifying it — the compiler refuses. Verified by
  execution: planting an unclassified variant reds with `E0004`. It lives inside
  the crate because it must read `CanonicalError`'s variants to keep §6.2 rule 4
  apart from rule 5, and `vault::canonical` is `pub(crate)` so an integration
  test sees only the `Canonical(_)` family (#635).
- **The vocabulary is deliberately COARSER than either error enum**, and the rule
  is: *a token may only draw a distinction BOTH implementations can make.* The
  worked example is trailing bytes — `ciborium` performs no EOF check, so Rust's
  parse discards them before the §4.3 step-4 comparison and it can only ever say
  `Unclassified`, while `conformance.py` names them exactly. There is therefore
  no `trailing_bytes` token. That is coarsening, not a lie; the `detail` text
  stays specific.
- **`tokens_agree` is a two-argument relation derived from §4.2 (#646), on
  `manifest_body` only** (`Comparison::PhaseDependentTolerance`, since #641:
  §4.2's two reader designs are the manifest body's, so `record`,
  `block_file`, `contact_card` and `bundle_file` tolerate 0 pairs). A pair is
  tolerated iff one member is RE-ENCODE-VISIBLE (`RuleToken::is_phase_dependent`:
  §6.2 rules 1-3, trailing bytes, the array sort disciplines) and both are in
  `tolerance.rs`'s `FREELY_ORDERED_MANIFEST_RULES`, which leaves out rule 4,
  `malformed_cbor`, `unknown_field` and the envelope/harness tokens. That is
  **30 of the 153 unequal pairs**, pinned as an exact SET against a second
  declaration in `tolerance_admits_only_phase_dependent_pairs`. It derives
  from one sentence §4.2 gained in #646: a re-encode-visible fault is unordered
  against every other manifest rule except rule 4 and the well-formedness
  precondition. **Until #646 it was a per-TOKEN predicate** (either token
  phase-dependent, bar `malformed_cbor`) that tolerated **58** pairs, four
  groups of them with no §4.2 licence: (A) trailing bytes beside a schema
  fault, (B) `array_sort_order` vs `rule4_tag_or_float`, which ordering 1
  fixes, (C) rules 1-3 vs rule 4, where §4.2 contradicted itself, and (D)
  re-encode-visible tokens vs `repeated_array_value`, where §4.2 was silent.
  #646 settled C as rule 4 outranks (vault-format §4.2's ordering-1 and
  rules-1-3 paragraphs), and A and D as free under the new sentence. B and C are now real disagreements. D had a measured LIVE
  divergence (Rust `repeated_array_value`, Python `array_sort_order`) and now
  has a committed witness, `diff_regressions/manifest_body/arraysort_plus_repeated_block_uuid.bin`.
  Mutation-proven: dropping `repeated_array_value` from the free set reds
  that witness's replay and the pair-set test, and restoring the per-token
  predicate reds the pair-set test. Pairs of two INTERPRETATION-time rules
  (`wrong_type` vs `missing_field`) are compared strictly, which is parity
  rather than spec. **What #646 did NOT change: the strict-comparison count.**
  A re-encode-visible token still excuses most mismatches, so the 17 committed
  single-fault `NonCanonicalEncoding` seeds were still not strict, and the
  `manifest_body` floor moved only 25 -> 26 (the PR #722 review's rule-4
  order witness). **#721 binds them by label**:
  `differential_replay_helpers/seed_binding.rs` reads the canonicality and
  uniqueness KAT fixtures that generated each seed (`expect_cause`, or
  `repeated_array_value`) and `agreement::judge_bound` requires BOTH sides to
  name that one token, whatever `tokens_agree` would excuse. That was 24 bound
  seeds, 17 of them re-encode-visible, and the floor was **43 of 61** (44 of
  62 since #723's non-map seed); #623's seven tail-swap seeds made it 31
  bound, 24 re-encode-visible, and 51 of 69, and #624's payload-key seed
  **32, 25 and 52 of 70**. The
  multi-fault witnesses are in neither fixture and stay on the pair relation;
  only files under `fuzz/seeds/manifest_body/` are bound at all, so a witness
  reusing a KAT label stays unbound. Two pins keep the binding live (PR #724
  review): the replay asserts every bound seed was judged, naming the ones
  that were not (the strict floor cannot see the seven bound seeds whose token
  is not re-encode-visible, since they count as strict unbound), and
  `every_binding_names_a_committed_seed` checks both directions, so a seed
  orphaned by a renamed KAT row reds. `judge` is private to `agreement.rs`,
  so the replay can call only `judge_bound`.
  Mutation-proven: switching the binding off, Rust naming rule 2 for the
  arraysort seeds, and Python naming `repeated_array_value` for them each red
  `differential_replay_full_corpus` (the last two are pairs §4.2 frees). A MISSING token is a harness failure; an UNRECOGNISED
  one is an ordinary disagreement. Both red the test. A Rust
  `internal_error` on any target is a harness failure too, whatever Python
  answered (#701): it is the Rust side failing, the twin of Python's
  `status: error`, never a verdict.
- **`manifest_body`, `block_file`, `record`, `contact_card` and `bundle_file` are
  token-compared (#634, #641; `contact_card` closed by #641/#691, `bundle_file`
  by #641 on 2026-11-07). `manifest_file` is BLOCKED,
  and the
  reason generalises: sharing an error enum is not sharing a granularity.**
  Measured on one file with `format_version = 0x0099`, Rust says
  `UnsupportedFormatVersion` (token `unsupported_version`) and Python says
  `ParseError` (token `container_malformed`). No mapping reconciles it —
  `header.rs` and the BODY sentinel check raise the same variant, so a per-variant
  token cannot tell the layers apart, and `ParseError` is one BASE class shared
  by every target's wire decoder (#640; the block and bundle envelopes now raise
  typed subclasses of it, `manifest_file`'s still raises the base). `bundle_file`'s envelope has the same SHAPE
  of fault and is compared all the same, because there the variant is not
  shared: `BundleFileError::UnsupportedFormatVersion` has one producer, so
  typing Python's one raise `unsupported_version` reconciled it — the single
  disagreement measured once the target was compared. `vault_toml` is left
  loose on purpose: #641 was closed without it (2026-11-07), since it is
  cleartext, never re-encoded, and its rejections already name the position
  (Section VT), so a token would add only a both-reject WHICH-rule check.
  `contact_card` needed the same treatment `record` did (below), one level
  up: its own byte-level well-formedness walk wired into
  `ContactCard::from_canonical_cbor` ahead of ciborium, and `codec/card.py`
  rewritten onto that phase order, plus a vocabulary of its own
  (`CardError::rule_token()`, `core/src/vault/rule_tokens/card.rs`) reusing
  the shared `RuleToken` enum rather than inventing a second one. **Ten**
  tokens, re-measured — `sed -n '/pub fn rule_token/,/^    }/p' | grep -o
  'RuleToken::[A-Za-z0-9]*' | sort -u | wc -l`. This said "8-token", which
  is how many the COMMITTED SEEDS span: a subtotal stated as a total, the
  failure this file names by name, and ROADMAP.md had it right ("8 tokens
  the committed seeds cover; `rule_token()` itself reaches ten") while this
  line did not (#698 review).
  Unlike `record`/`block_file`, the card has no forward-compat `unknown`
  bag, so a single-fault DEPTH seed cannot be constructed there. **A
  single-fault rule-4 seed can, and one is committed** —
  `rule4_tag_or_float__bignum_wide.bin` — which this line denied while the
  PR that wrote it generated exactly that file. The **four** precedence
  shapes needing an unknown bag are the fix-round-1 `created_at` ones
  (`undefined`, `depth_257`, `float`, `bignum_narrow`); the three this line
  used to name instead (`card_version` deferral, duplicate-vs-value,
  trailing-bytes-vs-entry-fault) are the task-10 shapes, which need no such
  bag. All of them live as in-section parity checks (Section RTS check 5,
  **8** `contact_card` cases since #698's review added the
  card_version-vs-missing-key row) with a Rust twin
  (`core/src/identity/card_order_tests/`; since #702 both read the same
  bytes, `core/tests/data/card_order_kat.json`), never as committed corpus rows — the #618 lesson: a cross-language row must not pin
  an order `docs/` does not fix, and crypto-design §6 fixes no report order
  for the card the way vault-format §4.2 does for the manifest body. `record`
  needed its Python decoder reordered into `record::decode`'s phase order and a byte-level
  well-formedness walk that runs before anything is interpreted, in both languages: in Rust
  in front of ciborium's parse (ciborium reads `undefined` and the two-byte simple forms as
  ordinary simple values, turns a bignum that fits 64 bits into an integer and accepts nested
  indefinite chunks — rejected anyway, but under a later rule; `cbor/well_formed.rs`'s module
  doc names the rule each breaks), in Python in front of `py_decode_record`'s map-head and key
  reads. That path does call `cbor2.loads`, on key and known-value slices (#671); what
  keeps cbor2's leniencies (it reads `undefined` and folds bignum tags into integers) out of
  the verdict is that `walk_body` has already rejected those bytes. `block_file` needed no decoder
  reordering, only Python-side typing: its merged sort/repeat check split, and its
  `format_version`/`suite_id` raises typed `unsupported_version` where they had been plain
  `ParseError`. All four of `record`/`block_file`/`contact_card`/`bundle_file` have committed single-fault
  seeds, generated and label-bound by
  `core/tests/rule_token_seeds.rs` and Section RTS, so CI makes a strict comparison per seed;
  the orders they rely on are PARITY, not spec (§6.1/§6.3 fix none; #668). A target
  is an `enum Target` (`differential_replay_helpers/targets.rs`, #664) whose
  classification (`Target::comparison`), two floors, crash-only-ness and Rust
  decoder are exhaustive matches, so a new target cannot COMPILE unclassified,
  where until #664 a test, a runtime panic and a harness arm caught it after
  the fact. That still let a compared target be moved OUT with the
  binary green, so since #700 membership is DERIVED as well:
  `differential_replay_full_corpus` reds when every reject-vs-reject pair of a
  target carries a token on both sides but the target is neither compared nor
  `Comparison::Blocked` (`manifest_file`, #640 — reached only by a fuzzed
  checkout's runtime corpus; the committed corpus holds no `manifest_file`
  rejection, so CI cannot see that entry's necessity).
- **The tolerance has committed WITNESSES**, because every other corpus row breaks
  exactly one rule and the comparison would otherwise pass vacuously. There
  are two since #646, which added `arraysort_plus_repeated_block_uuid.bin`
  (group D, above); the first is described here.
  `diff_regressions/manifest_body/arraysort_plus_indefinite.bin` breaks two at
  once: Rust names `array_sort_order`, Python names `rule2_indefinite_length`,
  same offset 929, both conformant. §4.2's ARRAY-SORT paragraph licenses that
  pair directly and by name ("out of array sort order and also breaks one of
  §6.2 rules 1-3"); three documents credited the later "no order among rules 1,
  2 and 3 themselves" paragraph instead, which is a different sentence and does
  not reach a pair one of whose members is an array sort discipline —
  `diff_regressions/README.md` had it right throughout. Its rationale lives in
  that README — ONE LEVEL UP, because the corpus walker feeds
  every file in a per-target directory to both decoders and skips only
  `.gitkeep`. A README inside the target directory becomes corpus input; that is
  how it was found. The walker's floor is now PER-TARGET
  (`Target::min_corpus_inputs`), because `seen > 0` was satisfied for `manifest_body`
  by that one always-present committed file: an emptied `fuzz/seeds/` left the
  only token-compared target replaying one input, itself a tolerated pair, and
  the test passed having compared nothing.
- **This DOES run in CI since #647, and the sentence it replaces is worth
  keeping because the gap lasted three slices.** This bullet used to read
  "Almost none of this runs in CI … the file is not even COMPILED in CI", and
  that was true: `differential_replay.rs` is
  `#![cfg(feature = "differential-replay")]`, no workflow enabled the feature,
  and so the corpus comparison, the tolerance, its negative control, the
  witness and `diff_replay.py`'s `rule` field were all local-only. `test.yml`'s
  `rust-test` job now runs the replay as a Linux-only step, inside the already
  required `cargo test (ubuntu-latest)` context, and
  NEGATIVE-CONTROLLED rather than assumed — re-pointing one ordered token reds
  `differential_replay_full_corpus`, because a gate that runs and catches
  nothing is #546 restated.
  **Two things the step needed before it was worth its comment, both found in
  the #656 review.** The flag was tied to the target by nothing but the text of
  one `run:` line, and with the feature off that target compiles to an EMPTY
  harness: `cargo test -p secretary-core --test differential_replay` was exit 0
  and `running 0 tests` (measured, both directions), so dropping `--features`
  would have restored the #647 state under a step name that still claimed to
  run the replay. `required-features` on a `[[test]]` entry in
  `core/Cargo.toml` makes it exit 101 instead. And the 36 s figure this bullet
  quoted for CI is a STEP duration, ~30 s of which is cargo re-fingerprinting
  for the differing feature set; the replay itself was **5.98 s** there against
  11-24 s locally, so CI was faster and the "cold `uv` environment" the bullet
  blamed is contradicted by the step's own log. Do not compare a step time
  against a test time. (Both figures measured the per-input spawn #655 replaced
  with one worker — 1.42 s locally after it — so re-measure, do not quote.)
  **Deleting the step reds `ci wiring` since #657; from #647 until then it
  was silent.** `actionlint` checks syntax, not step presence, and a
  required JOB going green proves nothing about the steps inside it.
  `scripts/check-ci-wiring.py` (code in `scripts/ci_wiring/`) parses
  `test.yml` and `rust-lint.yml` and fails if any row of its `REQUIRED_STEPS`
  table (this step, ffi-py's pytest step (#501), conformance.py, every
  hygiene guard, fmt/clippy/doc) has its step deleted or its command
  changed, is `if:`-gated off (only the three `linux_only` rows may carry
  `runner.os == 'Linux'`), `continue-on-error`,
  run under an overridden `shell:` / `working-directory:`, behind a `needs:`,
  left without a Linux runner, or behind a `pull_request` branch / path /
  `types` filter. A step's `name:` is not read. Measured: deleting this
  step, renaming its target, `if: false`, dropping `ubuntu-latest` from the
  matrix and emptying `RUSTDOCFLAGS` each red it with the named reason, and
  the PR #716 review's `shell: 'true {0}'`, `needs:` on a skipped job and a
  Linux gate on `fmt` red it too. It cannot pin ITSELF: its own deletion reds
  nothing until `ci wiring` is added to `protect_main`'s required contexts,
  which was done after #716 merged (2026-11-06; `protect_main` now holds 25
  contexts). The table pins the
  workflows and nothing pins the table, so deleting a row together with its
  step is silent; the full LIMITS are in the script's header.
  **State the residual scope exactly, because the wider claim is the one
  someone will want to make.** CI replays the COMMITTED corpus only —
  `core/fuzz/seeds/` plus `core/tests/data/diff_regressions/`, **193** inputs today
  (#641 added 57 generated single-fault seeds for `block_file` and `record`;
  #669 added 14 acceptance seeds for `contact_card`, `vault_toml` and
  `manifest_body`; #667 added 7 `nesting__` seeds for `record` and
  `manifest_body`, and #670 3 `record` default-omission seeds; #666 added 10
  more `manifest_body` seeds — 8 `wellformed__*` plus 2
  `nesting__257_unknown_bignum_{narrow,wide}`; #641/#691 added 17 committed
  `contact_card` single-fault seeds across 8 tokens, bringing 141 to 158, then
  two more `card_version` range seeds in #698's review for 160 —
  a further four two-fault `contact_card` rows were built and then moved to
  Section RTS check 5 rather than committed, per the #618 no-cross-language-
  row-on-an-unspecified-order rule, so the net addition is 17, not 21; #641's
  `bundle_file` slice added 13 single-fault `bundle_file` seeds for 173 — 9,
  plus a `_below` twin for each of its four equality checks in the PR #718
  review, since a check loosened from `!=` to `>` passed every `+ 1` seed;
  #719 gave `block_file`'s five equality checks the same twins for 178,
  and the PR #720 review `magic`'s on both targets plus a `block_file`
  `aead_ct_len` truncation for 181, and #646's group-D witness for 182, and the PR #722 review's
  group-A witness and rule-4 order pin for 184, and #723's non-map
  `manifest_body` seed for 185, and #623's seven `arraysort__*_tail` seeds
  for 192, and #624's `keyorder__payload_byte` seed for 193 —
  `every_equality_check_is_seeded_on_both_sides`
  in `rule_token_seeds.rs` now reds a one-sided check, reading the side off
  the decoder's own error).
  `core/fuzz/corpus/` is **gitignored**, so agreement on fuzz-DISCOVERED
  inputs is still proven only by whoever runs the fuzzer, and "the differential
  replay is in CI" must not be read as "the fuzz corpus is differentially
  replayed in CI". `Target::min_corpus_inputs` enforces a per-target floor so a corpus
  that shrinks fails rather than passing vacuously — over COMMITTED inputs
  only, since counting the gitignored runtime corpus toward it was fail-open on
  the one machine the floor protects: with `fuzz/corpus/` populated, a deleted
  seed still cleared the floor by tens of thousands (#656 review; measured —
  38 committed against 41 total now reds). It does NOT floor how many inputs
  reach a STRICT token comparison, which was **15 of 48** on `manifest_body`
  because every `NonCanonicalEncoding` cause is phase-dependent; since #658
  `Target::min_strict_comparisons` does, per target and over committed inputs
  (`token_coverage::is_strict_comparison`: both sides reject with a token
  and, on `manifest_body`, neither token is phase-dependent; or, for a
  label-bound seed (#721), both sides name its bound token), and each
  target's finish line prints the count, so re-measure from the CI log.
  Measured: re-pointing `WrongType` at `NonCanonicalUnclassified` moves 5
  `manifest_body` inputs onto tolerated pairs with the binary otherwise
  GREEN; the floor reds it (25 -> 20). **#666's ten new `manifest_body` seeds all reach
  it**, none excused: `RuleToken::is_phase_dependent` names `MalformedCbor`
  and `Rule4TagOrFloat` — the only two tokens any of the ten seeds can
  produce — `false`, so a mismatch on either is never tolerated. That was
  **26 of 61** before #721 (#646's two tolerance witnesses are tolerated pairs and
  so not strict; its rule-4 order pin is the 26th), was **43** after #721's
  label binding (above), was **44 of 62** after #723's non-map seed, **51
  of 69** after #623's tail-swap seeds, and is **52 of 70** since #624's
  payload-key seed, all read off the Rust replay's finish line (the binding
  is Rust-side only, so a Python sweep cannot see it). The 26 was re-measured
  by a `diff_replay.replay_bytes` sweep over
  the committed corpus rather than derived from `is_phase_dependent`'s match
  arms plus a per-row token column, which is what the "24 of 57" this
  replaces was (PR #689 review added the tenth seed,
  `wellformed__indef_text_split_utf8`). The other CI cover is unchanged: `manifest/token/tests/` (the blocking `cargo test
  --workspace`) and Section RTV (the blocking `clean-room conformance`
  job).
- **Token coverage is asymmetric between the two sides, and the Python half
  needed the identity check it did not have.** Rust pins all 35 variant→token
  mappings (`tests/mapping.rs`, a second independent declaration) plus 6
  end-to-end decodes. Section RTV originally asked only whether a token was
  somewhere IN the vocabulary, so a raise site re-pointed at a different but
  valid token passed every CI gate; it now asserts the exact token per class
  AND that the set the corpus produces is the expected set: nine tokens since
  #667's depth seeds added `malformed_cbor`, eight after #669, six at #634.
  Re-measure it from RTV's `PASS 3` line. Both directions
  mutation-proven with sha256-verified restores.
- **One mutation is GREEN UNDER THE TOLERANCE by design — and RED under
  `conformance.py`. The unscoped version of this sentence was wrong, and it
  is the reason #651 exists.** Swapping one phase-dependent token for another
  is tolerated by `tokens_agree`, since §4.2 declares that order free, so
  `differential_replay` does not flag it on an UNBOUND input. **Since #721 it
  does flag it on the label-bound seeds**: `ArraySortOrderViolation.token` ->
  `rule2_indefinite_length` reds `differential_replay_full_corpus` with 7
  named disagreements (measured at #721), one per `arraysort__*` seed —
  #623 added seven more such seeds, not re-measured — because a seed breaking
  one rule leaves no order to be free. The tolerance still excuses it on the
  multi-fault witnesses, rightly. This bullet then said
  "Nothing catches it and nothing should", which generalised one gate's answer
  to every gate. Section **RTV** reds the same mutation, and rightly: §4.2
  frees the ORDER two implementations may report rules in, and says nothing
  about a raise site changing which rule it names. Measured, twice, on
  `ArraySortOrderViolation.token` → `rule2_indefinite_length`:
  `UNEXPECTED_RED`, exit 1.
  **Name the CHECK, not just the section, because the obvious guess is
  wrong.** RTV's check 1 does NOT fire: it iterates `_TOKENED_CLASSES`, the
  seven `ManifestRejection` subclasses, and `ArraySortOrderViolation` is a
  plain `ValueError` subclass that is not among them. The sole catch is check
  4, the corpus-token SET EQUALITY (reported on the `PASS 3` line) — flipping
  the raise site removes `array_sort_order` from the set the corpus produces.
  **Generalise it:** a mutation result is a property of ONE gate. Every row in
  `scripts/mutate.py`'s table now names its gate (#651) so this cannot be
  written from pasted evidence again. Note also the narrower true statement
  about the tolerance itself: a re-encode-visible token is tolerated against
  the interpretation-time manifest rules as well as against another
  re-encode-visible one (30 pairs since #646). Every other
  mutation reds: an ordered token swapped for another ordered one (4 differential
  disagreements), a removed token (4 harness failures), a dropped `rule` field
  (25 harness failures), a dropped or flipped vocabulary row (Section RTV), and
  the three Rust ones.

`docs/vault-format.md` §4.2 gained the array-sort half of that freedom
(#621), and its SCOPE is narrow on purpose — an earlier draft freed the five
array SORT disciplines against BOTH fixed orderings, which collided with
ordering 1: rule 4 outranks "this section's schema checks" and the sort
disciplines ARE among them, so one paragraph fixed an order another declared
free. §4.2 now says three things separately: the sort disciplines are
unordered against §6.2 rules 1-3 and against ordering 2; no order is given
among §6.2 rules 1, 2 and 3 THEMSELVES either (a second, independent widening,
scoped to those three and not to the whole free set — the handoff's "the array
sort disciplines only" describes the first widening alone); and ordering 1
still binds them. The witness is licensed by the FIRST of those, not the
second: §4.2 says in as many words that a body out of array sort order which
also breaks one of §6.2 rules 1-3 may be reported as either. #646 then
generalised all of it into one sentence: a re-encode-visible fault (rules
1-3, the sort disciplines, trailing bytes) is unordered against every other
manifest rule except rule 4 and well-formedness. That frees sort order
against a repeated array value, too.

**The residual, stated exactly, because the obvious wider claim is false.**
Inside a forward-compat `unknown` subtree the check misses **duplicate map
keys and map-key order — and nothing else.** Every encoding-level
non-canonicality *is* rejected there: indefinite-length maps, arrays, text
and byte strings, and non-shortest-form integer and length prefixes. The
mechanism is the `from_secret_reader` call at the TOP of `decode_manifest`,
not anything on the unknown-key path: `ciborium`'s `Value` reader collapses
indefinite lengths and non-shortest heads at parse time, so any subtree is
already the *normalisation* of the wire bytes by the time it is examined, and
only properties `ciborium::Value` can still represent survive — `Value::Map`
is an ordered `Vec` of pairs, so entry order and repeats do. Do **not**
attribute this to `extract::value_to_unknown`'s re-serialise/re-parse hop;
that hop is an identity on an already-normalised `Value`, and `record.rs`,
which has no such hop, behaves identically. The practical consequence runs
the opposite way to the intuitive one: a v2 client that puts **one
indefinite-length item** inside an extension field makes those vaults
**unopenable by v1**.

**A SECOND residual, at the array level, and it is not an encoding rule at
all.** §4.2 forbids a repeated value in four of the five sorted arrays
(`vector_clock` and each `vector_clock_summary` by `device_uuid`, `blocks`
and `trash` by `block_uuid`); `recipients` is the **explicit exception** —
`parse_recipients` has no uniqueness check and a repeated `contact_uuid`
round-trips, since it denotes no additional grant. The re-encode catches
**none** of the four: sortedness and distinctness are independent — `[x, x]`
**is** sorted — and a body carrying a repeat re-encodes to itself byte for
byte, so the step-4 comparison never fires. They are enforced by explicit
repeated-value scans in `manifest/decode/entries.rs`, the same standing-
apart-from-the-re-encode arrangement `reject_floats_and_tags` has for rule 4.
`conformance.py` implemented the sort disciplines, ended with the re-encode,
and therefore **accepted all four repeat shapes** until #594 — the divergence
is now pinned cross-language by `core/tests/data/manifest_uniqueness_kat.json`
(6 rows, replayed by `manifest_uniqueness_kat_replays` and Section MUQ, plus
six `manifest_body` differential-replay seeds). Do **not** "tidy up" the
`recipients` asymmetry into a fifth rejection: that narrows a v1-frozen
decoder, and both `accepts_duplicate_contact_uuid_in_recipients` and the
corpus's `recipients__duplicate_contact_uuid` row exist to red when someone
tries. **#594's own text is unreliable on the spec half** — it reports these
rules as absent from `docs/` on the strength of `grep -c "uniq"` → 0, but the
spec says "Repeated values are forbidden" and has since `e29cb216`.

**The WRITER half is enforced too, as of #600, and the rule now lives in one
place per language.** §4.2 binds writers as well as readers ("writers MUST NOT
emit them and readers MUST reject them") and *neither* implementation enforced
the writer half: `encode_manifest` and `py_encode_manifest` could each emit —
and `sign_manifest` sign — a body their own decoders refuse. Availability, not
confidentiality: the manifest is owner-signed, so the producer is a caller in
this process (merge, repair, block CRUD all build a `Manifest` in memory). But
for a format frozen for decades with a clean-room mandate, an encoder that
emits a signed document its own decoder rejects is a real defect, and #599 had
just made the writer half normative, so the encoder was formally
non-conformant with `docs/`. Four things about the fix:

- **`core/src/vault/manifest/uniqueness.rs` holds the rule once**, and BOTH
  directions call it: `has_repeat` is the repeat scan the decoder had
  hand-copied three times, and `check_no_repeated_array_values` is
  `encode_manifest`'s new first statement. Since #903 both are built on
  `first_repeat_index`, which returns the CALLER-ORDER position of the
  repeating entry so `EncodeDuplicateBlockUuid` / `EncodeDuplicateTrashUuid`
  can carry it as `index` (an ordinal, never the uuid, #474); a sort cannot
  report that position, so the scan uses an ordered seen-set instead. The
  Python twin is `conformance_lib/codec/array_uniqueness.py`'s
  `first_repeated_value`, shared by `_check_sorted_and_distinct` and the
  new `check_no_repeated_array_values`. Seven hand-copies of one sentence
  from a frozen spec is how two directions drift, which is what #600 *was*.
- **Three NEW `ManifestError` variants**, not a reuse of the decoder's:
  `EncodeDuplicateBlockUuid` / `EncodeDuplicateTrashUuid` /
  `EncodeVectorClockDuplicateDevice`. Same ruling #586 took one slice earlier
  for the map-key twin — "the bytes you gave me repeat a uuid" and "the value
  you asked me to encode repeats one" are different events, and collapsing
  them would leave a caller unable to tell a corrupt file from a malformed
  in-memory manifest.
- **`recipients` is still the exception, on both sides.** Four rules, not
  five. Three Rust tests (one of them the pre-existing decoder test), the
  corpus row, and a Python writer case all red if someone folds it in —
  each verified by mutation. The corpus row needs its own run to see:
  a `cargo test --lib <filter> --test <name>` positional filter applies to
  BOTH targets, so a lib-shaped filter silently runs zero integration
  tests.
- **No fixture was regenerated, and that is the load-bearing evidence.**
  `encode_manifest` can no longer build the corpus's four rejecting bodies,
  so they are now built by post-hoc `ciborium` surgery — and every row's
  bytes are byte-identical to the ones #594 generated, which
  `manifest_uniqueness_kat_replays`'s rebuild-and-compare asserts against the
  committed JSON on every run. `git diff main...HEAD -- core/tests/data/` and
  `-- core/fuzz/seeds/` are both empty.
- **Enforcing a rule in the ENCODER can make the READER's test vacuous, and
  it did (#608 review).** `py_decode_manifest` re-encodes through
  `py_encode_manifest` for the §4.3 step-4 comparison, so the moment that
  encoder enforced §4.2 it began BACKSTOPPING the reader: delete the
  decoder's distinctness check and the body is still rejected — by the
  encoder, with a message containing every fragment Section MUQ's reader
  assertion looked for. Measured both ways: at #600's merge-base the mutated
  reader ACCEPTED and MUQ failed all four rows; with #600 and before the fix
  MUQ passed all four. The discriminator is
  `manifest_encode.ENCODER_REFUSAL_PREFIX` (`"cannot encode:"`), which lives
  beside the code that emits it so the two cannot drift: MUQ's reader half
  **rejects** that prefix, its writer half **requires** it. The Rust side was
  never exposed — it asserts `Verdict::Reject`'s `decode` and `encode`
  predicates separately, so a backstop cannot satisfy a decode assertion.
  **Generalise this**: whenever a check is added to one direction of a
  round-trip, ask what the OTHER direction's tests would still catch.
- **A two-sided property needs a fixture at each end (#608 review).** Every
  `vector_clock_summary` fixture in this tree planted its repeat in
  `blocks[1]`, deliberately, to catch a writer scoped to `blocks[0]` — and
  nothing caught the mirror image. `for block in m.blocks.iter().skip(1)`
  passed the ENTIRE workspace (2081 tests) and `conformance.py` 25/25;
  the Python `[1:]` equivalent likewise. Both ends are now planted, in both
  languages.
- **`Case`'s verdict is one enum, not a `bool` plus two `Option`s
  (#608 review).** The old shape made two invalid states representable and
  both were silent: a REJECT row with `expect_err: None` PASSED, degrading
  to "rejected somehow" — the exact vacuity #599 had removed — and the
  surgery-vs-encoder byte cross-check keyed on `expect_encode_err.is_none()`
  rather than on acceptance, so one unrelated field could switch off the
  corpus's only defence against `plant` drifting from `mutate`.
  `Verdict::{Accept, Reject { decode, encode }}` makes both unrepresentable
  and `accepts()` is derived.

Three things about that corpus are load-bearing and were **not** true of its
first version (all three found in the #599 review, all three measured rather
than argued):

- **Both sides check the fixture, not just the verdict.** The Rust replay
  rebuilds every row's body from the `CASES` table and requires a byte-identical
  match, and asserts the specific `ManifestError` variant; Section MUQ requires
  each rejecting row to be sorted-with-a-repeat *and* rejected by a message
  naming the repeat. Before that, `is_ok() == expect_accept` was the whole Rust
  assertion — a fixture whose four reject bodies were the single byte `0x00`
  passed, as did one with §4.2's only exception row swapped out.
- **Every array holds THREE entries and repeats are planted at both ends, in
  more than one block.** With two-element arrays a full adjacent scan and an
  `ids[0] == ids[1]` check are the same function; with the nested rows all in
  `blocks[0]`, a reader checking only the first block was conformant against
  the corpus (`if i == 0:` around the Python check left the suite green).
- **The generator no longer depends on `encode_manifest` declining to
  validate uniqueness — #600 closed that, and the tripwire fired exactly as
  the file's module doc predicted.** The doc had cited **#586** for it, which
  was wrong in a way that mattered: #586 was `CanonicalMap` accepting a
  duplicate **map key**, and closing it neither touched duplicate array
  **elements** nor made this generator fail (measured green across that
  change). #600 was the array-element twin, and closing *it* panicked
  `encode_case` at its `encode_manifest` call in both the generator and the
  replay's rebuild-and-compare. The bodies now come from `ciborium` surgery on
  the encoded all-distinct baseline; `Case` keeps its `mutate` column to drive
  the WRITER-side assertion and gains a `plant` column for the bytes, with the
  two ACCEPT rows asserting that surgery and `encode_manifest` agree byte for
  byte (the only cross-check possible — on a REJECT row the encoder produces
  nothing to compare against).

**`CanonicalMap` rejects duplicate map keys, at ONE choke point (#586).**
`CanonicalMap` sorts its keys at serialise time and used to accept a
duplicate silently, so `encode_manifest` could emit — and `sign_manifest`
sign — a body carrying one key twice: **ambiguous**, in the sense that two
conformant readers may resolve it differently while both accepting the
signature. The check lives in `to_canonical_vec`
(`core/src/vault/canonical/value.rs`), the point the **four vault-body**
encode paths funnel through (manifest, record, block, bundle) — not on
`push`, which would put a `?` on **55** production call sites whose keys are
provably-unique `KEY_*` literals to catch a condition only the other **7**
can create. (Measured: "~30" and "only two of them" were undercounts of
~1.8x and ~3x. The 7 are the runtime-keyed pushes in six forward-compat
`unknown` loops plus `record.rs`'s field-name push.) Five things worth
knowing:

- **`CanonicalValue::Borrowed` is deliberately NOT walked.** A duplicate
  key inside a forward-compat `unknown` subtree is the documented v1
  residual (crypto-design §6.2 rules 1 and 5 are scoped to material the
  reader *interprets*). Walking in would narrow a frozen decoder and red
  the `*__rule5_duplicate_key` corpus rows, which assert v1 accepts exactly
  that. `a_duplicate_inside_a_borrowed_unknown_subtree_is_deliberately_allowed`
  fails first and says so.
- **No frozen-spec edit was needed, and that was measured, not assumed.**
  crypto-design §6.2 rule 5 already forbids duplicate map keys flatly and
  states outright that the reader-side scoping is "not a licence for an
  encoder". So this makes the encoder conformant with an already-normative
  rule — the opposite of #600, the array-ELEMENT twin, where §4.2's writer
  half genuinely had to be raised to MUST NOT.
- **"All four production encode paths" was NOT "every canonical encoder in
  the crate", and one of the uncovered ones was signed — closed by #602.**
  `ContactCard::signed_bytes` (what the §8 hybrid self-signature commits
  to), `to_canonical_cbor` (the §6.1 fingerprint input) and
  `pk_bundle_bytes` (§7's HKDF input) reached `identity::card`'s own private
  `encode_map` or `legacy::encode_canonical_map`; neither deduplicated, so a
  caller could build an **ambiguous signed document** — one two conformant
  readers may resolve differently while both accepting the signature.
  Nothing was exposed (all keys are fixed literals), but that was a property
  of today's call sites rather than of the encoder, which is the posture
  #586 exists to replace.
- **The reachable shape is narrow.** `Record.fields` and every `unknown`
  bag are `BTreeMap`s, so the only way to build a duplicate is an
  `unknown` key colliding with a *known* key — §4.2 at the manifest layer,
  and equally §6.3 one layer down (`record.rs`'s field map, `block.rs`'s
  plaintext bag). `decode_manifest` never produces one (it parses such a
  key as the known one), so the producer is always a caller building a
  value in memory. That is what merge, repair and every block-CRUD path
  do.
- **`canonical_order` is now shared** between `Serialize` and the check,
  extracted so the two cannot drift onto different orderings: the check's
  whole claim is that adjacency in *that* order means equality, which is
  what makes one adjacent-pair sweep exhaustive rather than O(n²).

**#602 closed it, and the shape of the fix matters more than the fix.**
`core/src/vault/canonical/dedupe.rs` holds the rule once and
`legacy::{encode_canonical_map, canonical_sort_entries}` call it as their
first statement — the same "one implementation, called by both directions"
move #600 made for the array-element twin. Seven things about it:

- **Two checks, not one shared walk, and that is deliberate.**
  `to_canonical_vec` operates on `CanonicalMap` (borrowed `&str` keys, no key
  buffer ever materialised); `dedupe` operates on `ciborium::Value` (any key
  type, keys encoded to sort). They agree on the RULE and on
  `DuplicateKey`'s ordinal contract — second occurrence, canonical order,
  scoped to the map it was found in — not on a mechanism. Do not "unify"
  them: the whole reason `to_canonical_vec` exists is that record field names
  are decrypted plaintext and a key buffer that is never built needs no wipe.
- **That shared ordinal contract was VACUOUS in both implementations until
  the #627 review, and the measurement is the point.** Replacing
  `index: position + 1` with the constant `1` — in `dedupe.rs`, in
  `value.rs`, or in both — left the ENTIRE 99-binary workspace green. Every
  one of the thirteen `CanonicalError::DuplicateKey` index assertions in the
  crate put its duplicate at sorted position 0, so `assert_eq!(index, 1)`
  discriminated only against an ordinal naming the FIRST occurrence; the
  only non-1 values in the tree (`index: 2`, `index: 3`) are hand-built
  errors in conversion tests that never run the arithmetic. #586's
  `the_nested_ordinal_is_scoped_to_its_own_map` was written for exactly this
  and carries the line "Nothing else in this file distinguishes the two" —
  true of a global-vs-per-map counter, and not of a constant. Each side now
  has `the_ordinal_is_a_real_position_not_the_constant_one` over the same
  `["a", "bb", "bb"]` fixture (canonical order puts the second `bb` at 2),
  plus a nested case whose inner duplicate also sits at 2, so one fixture
  reds a constant AND a running count. **Generalise it:** a cross-
  implementation agreement asserted in three doc comments is not pinned by
  either side's tests until one fixture distinguishes the value from its
  most likely wrong constant.
- **#586's `Borrowed` carve-out has NO analogue here — but that is a
  property of today's TYPES, not a structural one, and the #627 review
  found the difference load-bearing.** That carve-out exists so a
  forward-compat `unknown` subtree keeps its v1-residual right to a repeated
  key (§6.2 rules 1 and 5 are scoped to material the reader *interprets*).
  Neither production caller can carry one *today*: `ContactCard` **rejects**
  unknown fields outright (`CardError::UnknownField`) and `SyncState` has two
  typed fields and no `unknown` bag. So `dedupe`'s walk descends through
  every map, array and tag it is given — **keys as well as values**, which
  the first version did not: `for (_, value) in entries` discarded keys while
  its sibling `reject_floats_and_tags` walked them, so a `Value::Map` used AS
  A KEY could carry a repeat straight into a signed body. Unreachable (all
  production keys are `Value::Text`) — which is exactly the "property of the
  call sites" posture the module exists to retire.
  **The claim was originally written as "structural rather than a judgement
  call", and `sync/state.rs`'s own doc comment falsifies it**: it promises
  "a future C.1.x adding new keys uses the same `unknown` opaque round-trip
  pattern as `Record`/`Manifest`". The day that lands, this unconditional
  walk narrows exactly the residual #586 preserves, as a
  `StateEncodeFailed` the device cannot clear. Both `dedupe.rs` and
  `state.rs` now carry that dependency, the latter where the change would
  actually be made.
- **No frozen-spec edit, and that was checked rather than assumed.**
  crypto-design §6.2's opening sentence enumerates what it binds — "the §6
  self-signed message, the §6.1 fingerprint input, … and `sender_pk_bundle` /
  `recipient_pk_bundle` in §7" — which is exactly the three card paths, and
  rule 5 already says its reader-side scoping is "not a licence for an
  encoder". The encoder was simply non-conformant. **`sync::state` is NOT in
  that enumeration** (OS-keystore state is not a `canonical_cbor(...)` byte
  string), so it gains the check by sharing a helper, not by spec obligation
  — do not cite §6.2 for it. It is also **unconditionally vacuous** there,
  but not for the reason first written: "`SyncState::new` already rejects a
  duplicate `device_uuid`, so no `SyncState` carrying one can be
  constructed" is false twice over (#627 review). Both fields are `pub` and
  `SyncState::empty` bypasses `new`, so a struct literal builds one freely;
  and `validate_clock_canonical` dedupes **array elements** by
  `device_uuid` while this check inspects **map keys** — so even a
  `SyncState` carrying repeats would not make it fire. What makes it vacuous
  is that every key on both levels is a fixed `&'static str` constant.
- **`card.rs::encode_map` was a near-duplicate encoder, and is now a 1-line
  delegation.** All three card paths funnel through it, so
  `canonical_error_to_card_error` is applied once rather than per call site,
  and its `DuplicateKey` arm is **live code on a live path** — merely not
  reachable from `ContactCard`'s *public* API, since every key it encodes is
  a fixed `KEY_*` literal. That is the point of the change; the arm's own doc
  now draws the distinction, because "dead" and "unreachable from the public
  API" are different claims.
- **The migration is byte-preserving, measured not argued.** The old
  `Value::Map` body survives as `dedupe::encode_map_allowing_duplicates`, a
  `#[cfg(test)]` oracle, and `signed_bytes` / `to_canonical_cbor` /
  `pk_bundle_bytes` are each asserted byte-identical to it. Mutation-proven
  in **both** directions: reverting `encode_map` to the pre-#602 body reds
  ONLY `card_encode_path_rejects_a_duplicate_key` (so the bytes genuinely did
  not move), and reversing `encode_canonical_map`'s sort reds all three
  byte-identity tests plus the pre-existing `pk_bundle_bytes_is_byte_pinned`
  (so they are not vacuous).
- **A sanctioned encoder must not be able to build a hostile fixture**, and
  the two tests that need such bytes solved it DIFFERENTLY — say so, because
  the first version of this bullet said "Both now use the ONE `#[cfg(test)]`
  `encode_map_allowing_duplicates` rather than a copy each" and that is
  false (#627 review; the same wrong claim stood in ROADMAP, the handoff
  twice, and `dedupe.rs`'s own caller list, while `card.rs`'s test-module
  comment stated the truth — four documents against the code).
  `manifest/decode/tests/canonicality.rs`'s
  `manifest_bytes_with_duplicate_nested_key`
  (repeat nested in a map inside an array, which is how the recursive walk
  caught it) is the ONE caller of the shared permissive encoder. card.rs's
  `duplicate_field_names_the_spec_key_as_a_static_str` deliberately does
  **not** use it — it assembles bytes inline with raw `ciborium`, the
  pattern `core/tests/identity.rs::card_parse_rejects_duplicate_keys` has
  always followed, because it wants PUSH order and the shared helper sorts.
  The three callers `encode_map_allowing_duplicates` does have are card.rs's
  byte-identity oracles, under the alias `encode_via_value_map`. Note the
  self-contradiction that should have caught this: the old bullet ended
  "which is the pattern the two adopted", one sentence after saying both
  adopted the helper.

**Every production canonical-MAP encoder in `core/src` is now behind one of
the two checks — measured, and the census is the claim.** The remaining
production `ciborium::ser::into_writer` calls are `block.rs`'s and
`manifest/decode/extract.rs`'s `value_to_unknown` plus `record.rs`'s
`UnknownValue::to_canonical_cbor`, all three re-emitting forward-compat
`unknown` subtrees verbatim — the one place a repeated key must stay
ACCEPTED. Re-run that census before widening this paragraph; the sentence it
replaced was true when written and false for two slices after. The recipe is
`grep -rn "ciborium::ser::into_writer" core/src`, then split production from
`#[cfg(test)]` by hand, then **subtract the two checked encoders and the
check itself** — note the word "remaining" above: run literally, the grep
leaves SIX production sites, not three, because `legacy.rs` (x3),
`value.rs` and `dedupe.rs` are themselves production `into_writer` callers.
`unlock/bundle/encode.rs`'s `canonical_key_cmp` is the one plausible
falsifier and is `#[cfg(test)]`.

**The v1 SENTINELS were the fourth member of that family, closed by #587,
and the interesting part is where it declines to follow #600/#602.**
`Manifest.manifest_version`, `.format_version` and `.suite_id` are `pub`
fields with no type invariant. `decode_manifest` has rejected anything but
the v1 values since v1; `encode_manifest` validated none of them, so a
caller could set `manifest_version: 7` and `sign_manifest` — whose step 1
IS `encode_manifest` — would hybrid-sign a body no v1 client can open.
`py_encode_manifest` had the identical gap. Four things:

- **`manifest/sentinel.rs` holds the rule, called as `encode_manifest`'s
  FIRST statement, ahead of #600's `check_no_repeated_array_values`.** That
  precedence is deliberate (a body whose *version* this client cannot speak
  should say so before complaining about arrays whose meaning is
  version-dependent) and is pinned by
  `the_sentinel_check_outranks_the_repeated_value_check`, so a future
  reordering of those two lines is a test failure rather than a silent
  change.
- **The DECODER is deliberately NOT routed through it — the opposite of the
  call #600 and #602 made, and justified rather than inconsistent.**
  `parse_manifest_map` interleaves each comparison with the `Once::require`
  that produces the value, so hoisting the three requires to feed a shared
  checker changes which error a body reports when it both declares a bad
  sentinel and omits a later required key: `UnsupportedManifestVersion`
  today, `MissingField` after. Silently, on a v1-frozen decoder — verbatim
  the #589 `Once::set` lesson. What sharing would have bought is bought
  directly: the three v1 values are already single-sourced as constants, and
  `each_v1_sentinel_is_rejected_in_both_directions` pins the only thing left
  that could drift, which fields are checked at all. **Generalise the
  inverse of the #589 note above**: "put the rule in one place, called by
  both directions" is this repo's default and is right most of the time, but
  it is not free when one direction's control flow is itself observable.
- **Three NEW `Encode*` variants, and here that is load-bearing rather than
  a style match — measured, not argued.** §4.3 step 4 re-encodes every
  parsed manifest through `encode_manifest`, so the new check runs on the
  decode path too. With the variants collapsed onto the decoder's three
  **and** `parse_manifest_map`'s own rejection deleted, the entire
  `secretary-core --lib` suite reported **602 passed, exit 0** — the
  re-encode rejected the body one step later with a byte-identical error.
  With them separate, that deletion reds **four** tests — the three in
  `sentinel/tests.rs` that assert a decode-side variant
  (`the_decode_side_check_is_not_backstopped_by_this_one`,
  `each_v1_sentinel_is_rejected_in_both_directions`,
  `the_decoder_reports_the_same_field_order_as_the_writer`) plus the
  pre-existing
  `decode::tests::rejection::rejects_unsupported_manifest_version`.
  **That figure was "exactly one" through the whole slice**, because it was
  measured with `cargo test --lib manifest::sentinel`, which reports
  `590 filtered out` — and the pre-existing decoder test is in those 590.
  A mutation scoped to a filtered target reports the filter's answer, which
  is the same trap this file already records one section up for
  `--lib`-vs-`--test`. Re-measure on the whole `--lib` target. Same #608 lesson
  as `ENCODER_REFUSAL_PREFIX`, reached from the error-TYPE side instead of
  the message side; Python keeps using the prefix, because its two
  directions raise the same class.
- **Section MSN adds no JSON fixture, deliberately.** Every other manifest
  corpus freezes BODIES, because for those rules the bytes are the
  contract. A sentinel rejection happens *before any byte is produced*, so a
  byte corpus would assert nothing the three writer cases do not. The
  section's docstring says so — an unexplained asymmetry between sibling
  corpora is how the next author concludes one of them is incomplete. (It
  does *load* one, borrowing a valid control body from
  `manifest_uniqueness_kat.json`.)
- **#587 broke a PRE-EXISTING section's rows, and the rule it broke was
  already written down four bullets up.** "Whenever a check is added to one
  direction of a round-trip, ask what the OTHER direction's tests would
  still catch" was applied rigorously *inside* MSN — that is what
  `_reader_is_not_backstopped_issues` is — and not at all to the sections
  that already existed. `py_decode_manifest` re-encodes through
  `py_encode_manifest`, so the moment that encoder enforced the sentinels it
  began answering for the reader in Section **MSH**
  (`manifest_body_shape_guards`), whose assertion is a bare
  `if want not in str(e)` and whose encoder refusal *contains the field
  name*. Measured: with the Python reader's three sentinel comparisons
  deleted, MSH scored **PASS, "15 mutations rejected"**, of which the
  `format_version` and `suite_id` rows were answered by the encoder. Closed
  in the #631 review with the same `ENCODER_REFUSAL_PREFIX` discriminator
  #608 gave MUQ; both rows now red. The `manifest_version` row was never
  affected — its `u8` width check fires first on 999, which is also why MSH
  was never independent cover for the reader's sentinel comparison, as MSN's
  docstring had claimed while naming the wrong file
  (`manifest_body_schema_guards`, which carries no sentinel mutation at
  all). **Generalise the generalisation:** applying a round-trip rule to the
  section you are writing is not applying it to the tree.

`docs/vault-format.md` §4.2 gained one normative paragraph binding writers
and fixing the report order — the same uplift #600 needed, and unlike
#586/#602, where the spec already bound the encoder.

**Two frozen-spec edits were made. No byte on disk changes, and both are
reversible** — but be precise about *whose* behaviour each documents, because
the writer and reader halves have different histories:

- `docs/vault-format.md` §4.2 now states the five array sort disciplines as
  normative, plus the repeated-array-value rules. **Writer side: longstanding**
  — `6e53b49d`, the first manifest commit, already sorted all five and named
  them in its module doc, so every manifest this codebase has ever written is
  sorted. **Reader side: NEW, at `a2da3d24` (#572)** — the same commit that
  added the normative sentence. `main`'s manifest decoder has no
  `ManifestError::NonCanonicalEncoding` variant, no re-encode-and-compare, and
  no array-order check at all (`parse_vector_clock` / `parse_blocks` /
  `parse_trash` sort a *copy* of the ids only to detect duplicates, never the
  input order). So the accepted-manifest set genuinely **narrowed** for
  anything this codebase did not write — do not summarise this as "no reader
  behaviour changed". The sort disciplines were enforced by the encoder and
  written down nowhere, so a clean-room implementer reading `docs/` alone
  would have emitted unsorted arrays and been rejected by the new check —
  exactly the property `conformance.py` exists to gate. The same section carries the
  per-rule split for `unknown` subtrees — a six-row table against
  crypto-design §6.2's six rules, with **2/3/4/6 enforced and 1/5 not** (rule
  6 is enforced by the parse or walk that finds item boundaries). Be
  careful with the mechanism, which is not uniform across those four: rules 2
  and 3 are caught by the §4.3 step-4 re-encode *for a normalising-parse
  reader* (a byte-retaining reader must check them directly, and the table's
  row 2 says so); rule 4 is never the re-encode, because a normalising parse
  preserves a tag or a float and re-encodes it identically — it is caught by a
  separate whole-body walk, which in this codebase is
  `reject_floats_and_tags` in `manifest/decode/mod.rs`, run before the
  re-encode. Alongside the table sits the byte-preservation MUST that makes
  re-emission possible, stated as a two-part obligation so that every
  representation is admissible on equal terms.
- `docs/crypto-design.md` §6.2 **rules 1 and 5** (map-key order; reject
  duplicate keys) are now scoped to material the reader *interprets*. The Rust
  decoder has always accepted both inside `unknown` subtrees — in `record.rs`
  and `block.rs` as well as here, verified by execution over twelve cases — so
  the unscoped rules had been inconsistent with the implementation since v1.
  Enforcing them instead would break forward-compat and change three modules.

`canonical_sort_entries` **still has a production caller** — the manifest
encoder is no longer it. #569 path 2 moved the manifest encode path onto the
borrowing `CanonicalMap`, but `sync::state::SyncState::to_canonical_cbor`
(`core/src/sync/state.rs:145`) still sorts a two-key vector-clock entry map on
the way to OS-keystore persistence. `encode_canonical_map` likewise keeps
`sync::state` and `identity::card`. Both also remain in use from `#[cfg(test)]`
oracles and fixtures — but not the same files, so do not flatten the two:
`canonical_sort_entries` is called from `record.rs` and the manifest module's
`test_support.rs`; `encode_canonical_map` from `record.rs`, `block.rs` and three
manifest test files. `block.rs` calls `canonical_sort_entries` nowhere, and
`encode_canonical_map` does not reach it either (it has its own inline sort).
Do not delete either as dead.

### Atomic-write contract

`core/src/vault/io.rs::write_atomic` uses `tempfile::NamedTempFile::persist` for `rename(2)` / `MoveFileExW` semantics under the manifest and block writes. The `tempfile` dependency is **pinned to an exact version** (`=3.27.0` in [core/Cargo.toml](core/Cargo.toml)) — not a caret range — so any patch / minor / major bump requires a deliberate edit + changelog review. This is intentional: a regression in `persist` semantics (e.g. silent fallback to a non-atomic copy) would weaken the §9 atomicity guarantee that orchestrator crash-recovery relies on, and Cargo's default `"3"` shorthand would let `cargo update` move the resolved version inside the 3.x range without anyone noticing.

When adding any other dependency on a security-critical path, follow the same pattern (exact pin + a comment explaining why).

### Workspace-wide invariants

- `#![forbid(unsafe_code)]` is set in the root workspace lints — do not introduce `unsafe`. If a primitive truly needs FFI, isolate it in its own crate behind a reviewed boundary.
- Clippy must stay clean with `-D warnings`. Don't ship a PR with new warnings expecting them to be cleaned up later.
- KATs in `core/tests/data/*.json` are pinned against published vectors (NIST FIPS 203 / 204, RFC 8032 / 7748 / 5869 / 9106, BIP-39 Trezor canonical). When upgrading a primitive crate, re-run KATs explicitly — a passing test suite is necessary but not sufficient.
- The mutation harness's (#644, `scripts/mutation_harness/`) two liveness proofs are **both before/after COMPARISONS** — each takes a reading on the clean tree, one after the substitution, and requires the two to DIFFER. A reading that did not MOVE is `NOT_LIVE` whatever it equals. An ABSENT BASELINE — cargo naming no artifacts, a build that FAILED on the clean tree, a probe that could not run or printed nothing, a subprocess outliving its timeout — is `NOT_LIVE` whatever the mutated side did, and a mutated-side reading that could not be taken (a timeout, an artifact cargo named but that had vanished when hashed, a changed artifact SET) is `NOT_LIVE` too. The one deliberate asymmetry, pinned in both directions: a mutated tree that no longer BUILDS is live under the Rust proof (the compiler demonstrably saw the change), while a module the mutation made unimportable is `NOT_LIVE` under the Python one (no value to compare; under-reporting costs a re-run). **Until the PR #652 review the Rust `BUILD_FAILED` reading was a sentinel KEY inside the hash map that the comparison never looked for**, so a failed baseline fell through to the set comparison and two differently-failing builds — a shifted diagnostic line, a "Blocking waiting for file lock" line from a parallel session — scored `live=True` with no artifact ever produced: the fail-open direction, in the mechanism built to close it, while the module's own comment said both sentinels were recognised. The reading is now a typed `RustObservation` whose `kind` the comparison must dispatch on before it can reach a hash, and the FIRST thing this branch's fix wave did was run the harness against that fix (undo the guard; the named test reds; restored, sha256-verified). **The Python half was a post-condition check, not a comparison, until the final whole-branch review**: it asked only `observed == probe.equals`, so a no-op mutation whose `equals` was copied from the spec's `old` side reported `live=True, GREEN_AS_EXPECTED` — a false green of #644's own class, emitted by the harness built to detect them, and reachable by one plausible author error (measured in both directions; the fix reds it as `NOT_LIVE`).
- **The asymmetry between the two is about what a change PROVES, not about which one detects a change**, and an earlier version of this bullet inverted exactly that. A mutation report names which mechanism was used. Python observes the value a FRESH INTERPRETER binds — strong: it is what the real class-body-splice false green needed to be caught. Rust observes only that `cargo build`'s named artifacts changed CONTENT — weaker: it proves the compiler emitted different bytes, not that the mutated expression's behaviour changed at runtime. `rustc` embeds a whole-file content checksum into `.rmeta` for every `SourceFile` that contributes to the crate, so **no same-file textual edit to a file the crate's build graph actually reads can ever be reported `NOT_LIVE`** under the Rust proof — measured twice during the build (a comment before an item moved its span; a comment on the file's last line still changed the checksum). The only way to test a genuinely compiler-invisible Rust edit is to mutate a file the build graph does not read at all (`scripts/mutation_harness/controls_rust.py`'s `C10`, which mutates a `README.md` no `mod` declares).
- **`--self-test`'s own accounting is derived from its three tables AND censused against what ran**, which took two rounds because the obvious half is not the whole fix. Its printed total was `len(POSITIVE) + len(NEGATIVE) + 5` and its outcome-coverage set carried a hardcoded `RESTORE_FAILED`, so deleting a check's INVOCATION — the function left intact — printed "18/18 checks passed" and a green coverage line having run 17. Deriving the total from a `STANDALONE_CHECKS` registry closes that, and **on its own re-creates the same fail-open one level up** (measured: with the total derived and the whole invocation loop deleted, `--self-test` printed "19/19 checks passed", exit 0, having run 14 — a denominator read off a DECLARATION says nothing about what RAN). `execution_census` compares the labels that executed against `declared_labels()`, both directions plus repeats. Generalise it: deriving a count from a table proves the table was READ, never that its rows were EXECUTED. The residual the first version disclosed — nothing verified that `run_self_test` actually CALLS `execution_census` — is closed by a pytest that substitutes a recording census and asserts the call (PR #652 review), alongside pytests for the exit code and for a check that RAISES (now a named `FAIL` that lets the rest run, where it used to abort the loop before the census).
- **The value types refuse the states the design calls impossible (PR #652 review).** Until that review the guarantee that `NOT_LIVE` and `UNEXPECTED_GREEN` never share a row was a property of `runner.py`'s control flow alone: `MutationResult` had no `__post_init__`, so a `NO | UNEXPECTED_GREEN` row was representable and rendered; `MutationSpec.expect` was a free string, so `expect="Red"` built a spec that classified a live green as `GREEN_AS_EXPECTED` (exit 0) — reachable by every control and test, which build the dataclass directly and never pass through `spec.py`; and `GateResult.is_red` read `exit_code` without consulting `timed_out`. Now `_row_shape_problem` refuses every contradictory row (mutation-proven: disabling it reds `test_a_self_contradictory_row_is_unrepresentable`), `expect` is an `Expect` enum, `is_red` RAISES on a timed-out result, and the Rust reading is the `RustObservation` sum above. Two more contracts from the same review: `expect_red` counts a name only on an output LINE carrying `FAIL` (control C14; mutation-proven), and every abort — not only `RestoreFailed` — carries the rows measured before it as `RunAborted.partial_results`, with exit 3 (tree may be dirty) kept apart from exit 4 (harness error, tree restored), where a typo'd `path` used to be a bare traceback with exit 1 and no table.

### Swift log hygiene: default-deny at `privacy: .public` (#467)

The iOS/macOS tree logs diagnostics at `os.Logger`'s `privacy: .public`, which
disables the unified log's default redaction so a line survives into a sysdiagnose
(#456). That is sound only while no error reaching such a site carries a secret —
and that used to be a doc-comment convention. It is now structural:

- **`SecretFreeError`** ([ios/SecretaryVaultAccess/Sources/SecretaryVaultAccess/SecretFreeError.swift](ios/SecretaryVaultAccess/Sources/SecretaryVaultAccess/SecretFreeError.swift)) is the allowlist. Conforming a type is a **security decision** — a claim that its diagnostic text carries no vault plaintext, password, mnemonic, or key bytes. It is a *rendering* protocol, not a bare marker: a type safe in most cases but secret-bearing in one overrides `diagnosticDescription` and redacts at source rather than being excluded wholesale.
- **`diagnosticDetail(_:)`** is the only sanctioned renderer, and it **default-denies**: an unconformed type is never described, degrading to `<undisclosed <Type> domain=… code=…>`. `userInfo` is deliberately never read. The `NSError` branch is load-bearing — a Foundation file error arrives in a `catch` with dynamic type `NSError`, so `as? SecretFreeError` fails even when `CocoaError` conforms.
- **`foldDiagnostic(_:)`** ([DiagnosticLog.swift](ios/SecretaryVaultAccess/Sources/SecretaryVaultAccessUI/DiagnosticLog.swift)) applies the policy once at each of the 23 view-model fold sites: it logs the gated detail *and returns it* for the typed error's carried payload, so the two cannot drift apart and a new fold site cannot set a payload without logging.
- `DeviceUnlockError`'s conformance lives in `SecretaryKit`, not `SecretaryVaultAccess` — the latter does not depend on `SecretaryDeviceUnlock`. Swift registers conformances process-globally, so the cast still finds it at runtime.

Adding a new `.public` log site means calling `diagnosticDetail`; adding a new error
type that reaches one means conforming it after review. Forgetting either degrades a
log line — it never leaks. `ios/scripts/check-public-log-hygiene.sh` enforces the
first half; nothing but review enforces the second.

The guard's exceptions live in `ios/scripts/public-log-hygiene-allowlist.txt`, keyed
on the **exact trimmed source line** rather than a substring — a substring entry
exempts every future line in the same file that happens to contain it, which was
demonstrably exploitable. Re-indenting an exempted line keeps the entry valid;
editing its content does not, so a bypass line cannot be quietly repurposed. Adding
an entry is a security decision; rules 1 and 2 deny by default, rule 3 (bare
`"\(error)"` interpolation) is an explicitly-labelled best-effort denylist because
no line-based matcher can cover that class without parsing Swift.

### Kotlin log hygiene: there is no `.public` to opt into (#472)

logcat has **no redaction concept**. There is no `privacy:` qualifier to set —
every line is readable via `adb logcat` on a debuggable build and is captured
into bug reports, so every line is the equivalent of iOS's `privacy: .public`.
The sink itself is therefore what gets guarded, not a marker on it.

- **`SecretFreeThrowable`** ([android/vault-access/src/main/kotlin/org/secretary/diagnostics/SecretFreeThrowable.kt](android/vault-access/src/main/kotlin/org/secretary/diagnostics/SecretFreeThrowable.kt)) is the allowlist, and declaring it is a **security decision** — the same claim `SecretFreeError` makes on iOS. It is a *rendering* interface: an arm that is secret-bearing overrides `diagnosticDescription` and redacts at source instead of the whole type being excluded.
- **Kotlin has no retroactive conformance.** iOS's one real retroactive conformance — [`extension DeviceUnlockError: @retroactive SecretFreeError {}`](ios/SecretaryKit/Sources/SecretaryKit/VaultAccess/SecretFreeErrorConformances.swift) (`SecretFreeErrorConformances.swift:47`) — has no Kotlin equivalent, so JDK, Android-framework and uniffi-generated throwables can *never* implement the interface — and those are exactly the types that arrive at a `catch (e: Exception)`. The deny path is the **normal** path here, not the degenerate one. That is why `diagnosticDetail` appends the **cause chain as fully-qualified type names**: a class name is a compile-time constant and cannot carry runtime data, so the chain is as fail-closed as a bare marker while recovering most of what the stack trace was worth.
- **`SecretaryLog`** ([android/kit/src/main/kotlin/org/secretary/diagnostics/SecretaryLog.kt](android/kit/src/main/kotlin/org/secretary/diagnostics/SecretaryLog.kt)) is the only file in the tree permitted to reference `android.util.Log`, and it has **no overload that hands a `Throwable` to it**. The three-argument `Log.w(tag, msg, throwable)` form prints `toString()` — class name plus message — for the throwable and every cause, so making it unrepresentable at call sites is the whole mechanism. This is the `foldDiagnostic` analogue: policy applied once, in one place.
- **`SaveCryptoFailure` / `CorruptVault` are no longer redacted — and the reason
  they once were is the reason #474 exists.** `BrowseMapping.kt:27` maps
  `SaveCryptoFailure` explicitly and carries the raw Rust detail, which via the
  bridge's fold of `VaultError::Record(_)` was `RecordError::DuplicateKey`'s
  decrypted CBOR field name. Both platforms redacted the arm wholesale, losing
  the detail for every corruption diagnostic rather than just the leaking one.
  #474 fixed it at the source instead: plaintext-bearing `core` error payloads
  carry a `&'static str` map-level hint plus an ordinal, never the key, and the
  `ciborium` message — whose `Display` is its `Debug` form — is discarded at the
  boundary by `core/src/cbor/mod.rs`. **`InvalidArgument` stays redacted on both
  platforms**: its payload is platform-authored — `RecordEditModel.kt:179`/`:193`
  (Kotlin) and `RecordEditViewModel` (Swift) each interpolate a decrypted
  record's field name into it — so #474's data-free-by-construction guarantee
  does not reach it. No issue tracks that payload class itself; #473 / #476
  track the separate question of these carried diagnostics being rendered as
  on-screen copy. Do not sweep it into "align the platforms".

- **Conform the wrapper types you own.** `diagnosticDetail` default-denies, so an internally-authored wrapper left unconformed does not merely lose its own text — every nested wrap that renders it through the gate discards the message it was just built to carry. `CloudFolderException` / `VaultMirrorException` / `DeviceUuidException` were missed in #472 and the entire cloud-sync failure path collapsed to `<undisclosed org.secretary.mirror.CloudFolderException>`, throwing away `SafCloudFolderPort`'s own gating one frame later (fixed in #475). Default-deny is the right default for types you did NOT author; for a type whose every construction site is a fixed Kotlin literal, conforming it is the whole point of the interface. Assert on message CONTENT when you do — the pre-existing mirror tests asserted only on exception TYPE, which is why this shipped unnoticed.

Adding a log site means calling `SecretaryLog`; adding an error type that reaches
one means declaring it `SecretFreeThrowable` after review. Forgetting the second
degrades a log line to `<undisclosed …>` — it never leaks.
`android/scripts/check-log-hygiene.sh` enforces the first; nothing but review
enforces the second.

The allowlist (`android/scripts/log-hygiene-allowlist.txt`) is keyed on the
**exact trimmed source line**, never a substring — same semantics and same
reasoning as #467's. It is split into three sections by review weight: *security
decisions* (rules B1/C — a value that can carry a secret; rule A is an
absolute prohibition enforced by the sanctioned-file constant and never has
entries), *the policy itself* (rule B3 — the two `toString()` self-renders that
ARE the sanctioned rendering), and *non-throwable receivers* (rule B2 only — the
receiver simply is not a `Throwable`). Keeping the first section short is what
keeps its entries meaningful.

**`is_comment_line` is a security control, and it lives in
`scripts/lib/hygiene-allowlist.sh` beside `allowlisted` because both guards need
the same copy.** Everything it calls prose is unscanned against *every* rule, so
its bugs are blanket bypasses. It has had two, and they are the same mistake on
opposite sides of a block comment: `/* */ <code>` (round 1) and `*/ <code>` on
the second line of a two-line comment (#475, which affected the iOS guard too).
Both are pinned by positive controls on both platforms. If you touch it, mutate
it and watch `CM3`-`CM5` / `P19`-`P20` fail.

### Rust error payloads: data-free by construction (#474)

`RecordError::DuplicateKey` used to format a decrypted CBOR field name into its
`#[error]` message. That string reached iOS as `VaultAccessError.corruptVault`
and Android as `VaultBrowseError.SaveCryptoFailure`, and because Rust owned the
only copy of the leak, both platforms had no cheaper fix than redacting those
arms wholesale — losing the detail for every corruption diagnostic, not just
the leaking one. #474 fixed it at the source: every `core` error payload is now
one of three reviewed shapes.

- **Plaintext-bearing.** A field or key name that could echo decrypted content
  is replaced by a `&'static str` map-level hint plus an ordinal (e.g.
  `RecordError::DuplicateKey { field: &'static str, index: usize }`,
  mirrored by `BlockError::DuplicateKey`) — compile-time constants standing in
  for the runtime value, never the value itself.
- **`ciborium` passthrough.** `ciborium`'s `Display` is its `Debug` form, and
  `Error::Semantic` / `Error::Value` each carry a `serde::de::Error::custom`
  message that can embed the offending value. [`core/src/cbor/mod.rs`](core/src/cbor/mod.rs)
  is the **only** place in the tree that ever sees that upstream message —
  `classify_de` / `classify_ser` discard it and project onto a fieldless
  `CborErrorKind` plus an optional byte offset (`CborFault`), so the message
  cannot reach an error variant regardless of what a future `ciborium` version
  does.
- **Already-disclosed.** A handful of variants carry content the threat model
  already treats as public — `vault.toml` is cleartext on disk (vault-format
  §2), and `std::io::Error`'s path + errno is visible to anyone who can read
  the vault folder. These are reviewed, individually justified allowlist
  entries, not a structural exemption.

The guard is now a package, [`scripts/payload_guard/`](scripts/payload_guard/),
entered via [`scripts/check-error-payload-hygiene.py`](scripts/check-error-payload-hygiene.py)
(see the Commands block above), and it fails closed: an unrecognised payload
type is a FAILURE, not a pass. It covers **four scan roots**, each described
as data in [`payload_guard/roots.py`](scripts/payload_guard/roots.py)'s
`SCAN_ROOTS` — `core/src/**`, `ffi/secretary-ffi-bridge/src/**` (#480), and,
as of #486, the two binding wrapper crates `ffi/secretary-ffi-py/src/**` and
`ffi/secretary-ffi-uniffi/src/**` — with **six rules** (E6 added in #515): `E1` (a variant's
payload type must be data-free by construction; all four roots), `E2` (a
bridge/wrapper gated-prose field is permitted only under one of six PINNED
names — `detail`, `uuid_hex`, `block_uuid_hex`, `recipient_fingerprint_hex`,
`expected_fingerprint_hex`, `got_fingerprint_hex` — **and** only with the
type spelling that root accepts, which is PER-ROOT as of #500: `Detail` on
the bridge, `String` on the two wrappers. The bridge permits **no** `String`
under a gated name; `BP51` pins that denial), `E3` (every CONSTRUCTION
SITE of a gated field must build its value from a sanctioned source — bridge
and both wrapper roots), `E4` (every `impl GatedDetail for X` must live in
[`ffi/secretary-ffi-bridge/src/error/detail.rs`](ffi/secretary-ffi-bridge/src/error/detail.rs)
and name a type the guard scans — **bridge-only**, `GatedDetail` is
`pub(crate)` there so no wrapper crate can implement it), and `E5` (**wrapper-
only**: `format!` is confined to each wrapper crate's own sanctioned
`detail.rs` — the bridge is excluded because most of its `format!` sites
build filenames, a legitimate non-error use), and `E6` (**bridge-only**,
#515: the `Detail(` tuple-struct constructor may be written only in
`error/detail.rs`, and that file may declare no submodule beyond `private`
and `tests` — the second half is the load-bearing one, because a descendant
module inherits the private field's visibility and can live in any file).
Gated-field construction is
therefore CI-enforced across the bridge and both wrapper crates: a new
producer that hand-rolls a `format!` into a gated field fails in the Rust
author's own PR — the same sink-pinning move `SecretaryLog` (#472) and
`diagnosticDetail` (#467) make for their own platforms. Its allowlist
([`scripts/error-payload-hygiene-allowlist.txt`](scripts/error-payload-hygiene-allowlist.txt))
is sectioned by review weight; the highest-weight section (Section 3) holds
**construction-site claims the guard structurally cannot verify** under
`core/src/**`, where `E1` sees only DECLARATIONS (a field's type), not
producers — an entry there is a point-in-time claim, verified by reading
every current constructor, that no producer interpolates vault plaintext.
Re-verify it whenever a producer changes.

#486/#487/#488 closed the three residuals a prior version of this paragraph
named as open, all structurally:

- **#487 — the `io::Error` payload position.** `E3` now reads a FOURTH
  candidate position, beyond a gated field's initializer/`let`/assignment:
  the payload argument of `io::Error::new(kind, PAYLOAD)` /
  `io::Error::other(PAYLOAD)`. The in-tree production site
  ([`ffi/secretary-ffi-bridge/src/repair/orchestration.rs`](ffi/secretary-ffi-bridge/src/repair/orchestration.rs))
  now routes through `detail::io_gated_with_path_and_advice`. (#496
  renamed it: the first spelling put the call site's remediation advice in
  `context` position, i.e. at the HEAD of the message, so the composed
  string read "if that file exists … must be fixed instead: No such file
  or directory; state file path: /…" — the clause preceding the only
  mention of the file. #487's `io_gated`/`io_gated_with_path` pair had no
  other caller and was retired.)
- **#488 — the laundering shapes.** A local `let detail = format!(...)`
  re-wrap and a post-construction `x.detail = ...` assignment are now
  candidates in their own right (`E3`'s second and third forms).
- **#486 — the wrapper-crate boundary.** `ffi/secretary-ffi-py/src/**` and
  `ffi/secretary-ffi-uniffi/src/**` are now scan roots under `E1`/`E2`/`E3`
  plus the new `E5`; previously a review-only trust boundary, now CI-enforced
  under the rule set `roots.py` records for each root (not identical to the
  bridge's — see the paragraph above: the wrapper roots take `E5`, which the
  bridge does not, and do not take `E4` at all. They also used to get an
  extra `E3` acceptance the bridge was denied — shape 5 — retired in
  #497/#500).
- **DEFERRED-INIT regression, found in this branch's own final review.** A
  type-annotated `let` with NO initializer (`let detail: String;`, its
  value written on a later, separate `detail = <expr>;` statement) reads to
  `GATED_INIT_RE` exactly like a genuine declaration, and once #488 added
  `;` as an `initializer_end` terminator its extracted slice went from a
  garbled, accidentally-denied mess to a clean bare `String` — which arm
  3's declaration acceptance then waved through, a real regression against
  the pre-#488 guard (DENIED at merge-base `7fa210c`; ZERO findings before
  this fix). Closed by denying arm 3's bare-`String` acceptance whenever its
  terminator is `;`: none of the three genuine declaration positions
  (struct field, enum field, fn parameter) is ever itself `;`-terminated —
  only a `let` statement is. Pinned by `BP44`.

**#500 — the `Detail` newtype: what the compiler now enforces, and where
that stops.** Every gated payload field in `ffi/secretary-ffi-bridge` is
declared `Detail`
([`error/detail.rs`](ffi/secretary-ffi-bridge/src/error/detail.rs)'s
`pub struct Detail(String)`), whose inner field is private to the
`error::detail` module **and its descendant modules** — Rust privacy is
SUBTREE-scoped, not file-scoped, so `mod ext;` there plus `#[path]` would
hand the minting capability to an unreviewed file while the one-file review
of `detail.rs` saw only the `mod` line (verified by execution: sibling
module `E0423`, descendant module compiles clean, guard silent). This said
"private to that one file" until #515, which made it true by adding guard
rule **E6**: the `Detail(` constructor may be written nowhere else in the
bridge, and no submodule beyond `private` and `tests` may be declared in
`detail.rs`. A `String` therefore does not TYPECHECK in any of those
positions, however it was produced — including through all four E3
laundering shapes the bullet below lists as unwatched, and through shapes
nobody has enumerated. `ScanRoot.gated_field_types` was then narrowed to
`{Detail}` on the bridge, so a new bridge error type cannot opt back out by
declaring the old spelling (`BP51` denies, `BN28` accepts). On the bridge,
E3 is now **defence in depth** rather than the enforcement — the same
demotion E4 took when `GatedDetail` was sealed in #496.

**The sentence this invites, and which is wrong, is "laundering is fixed."**
Four boundaries, each stated as a boundary rather than a caveat:

- **The two wrapper crates are UNCHANGED.** `ffi/secretary-ffi-py` and
  `ffi/secretary-ffi-uniffi` keep `detail: String` on their **own** error
  types — uniffi's UDL must project a `string`, PyO3 exceptions take a
  message, and making them `Detail` would need a `custom_type!` conversion
  adding UDL surface for a type unwrapped one line later. Rules E2/E3/E5
  remain their **only** enforcement, at exactly the strength they had
  before. Each pass-through arm gained one unwrap where a bridge payload
  becomes a wrapper `String`, and it sits immediately beside the wrapper's
  own construction site, so it is a **projection, not a gate**. Note the
  spelling, because the obvious one is denied: every gated-field initializer
  **that unwraps a bridge payload** routes through `detail::project(d)`,
  whose whole body is the single `Detail::into_string()` — most such sites
  are in ffi-uniffi, the rest in ffi-py's `repair_preview.rs` — because the
  inline `detail: detail.into_string()` matches no E3 arm and denies (`WP6`;
  each crate's `detail.rs` says so outright). `project` is not a fourth arm:
  it is a call into the crate's sanctioned module, i.e. the `detail::*` arm
  the rule summary above already lists. The wrapper's OWN authored
  diagnostics — which never held a `Detail` — take the other two arms: in
  ffi-uniffi's production code, string literals plus calls to the other
  `detail::*` constructors (`arg_len`, `indexed_arg_len`,
  `nested_indexed_arg_len`, `range`, `repeated_record_uuid`). ffi-py's *bare*
  `.into_string()` calls in `errors.rs` are all `new_err(...)` **arguments**,
  a position E3 does not read at all, and their receiver is not always
  `detail`: some carry another gated name (`uuid_hex`,
  `recipient_fingerprint_hex`, `block_uuid_hex`). **This bullet gives no
  counts since #1018**: each one moved with every error variant or
  constructor added, no gate checked them, and none of the conclusions
  depends on one. Re-derive by grep. The design doc's §4 exists for this
  sentence — do not flatten the two roots into one claim.
- **The guarantee is per DECLARATION, not per root.** It covers the
  fields that hold the real type. A NEW bridge error type can still declare
  its gated field through a renaming import — `use std::string::String as
  Detail;` — which compiles, and which **both E2 and E3 pass**: verified by
  execution, that declaration plus an E3 arm-4 parameter re-wrap scans with
  ZERO findings. **That sentence is true of the CLASS but must not be read
  as "#500 opened this"** — the blind spot MOVED SPELLING and SHRANK, and
  both halves are measured, not argued:
    - *Moved.* The guard matches the accepted gated-field type by spelling,
      so the attack is always "import something under the accepted name."
      At merge-base `3775ef5` the accepted spelling was `String`, and that
      exact line — `use std::string::String as Detail;` with `detail:
      Detail` — was **DENIED** (4 findings: E2, E1, E3 x2), while its
      `String`-spelled equivalent `use secret::SecretHolder as String;`
      with `detail: String` was **ACCEPTED** (0 findings). On this branch
      the two swap exactly: `as Detail` accepts (0), `as String` denies (2).
      Same hole, relabelled by the narrowing of `gated_field_types`.
    - *Shrank.* The `type`-ALIAS form of the same attack is now **denied on
      all four roots** where merge-base accepted it. `type String =
      SecretHolder;` with `detail: String` scored 0 findings at merge-base
      and reds the branch (`type Detail = String;` likewise: 2 findings),
      because `run_real_scan`'s `shadowed_type_names` — `alias_candidate_
      names` union `discover_local_detail_decoys`, machinery that does not
      exist at merge-base at all — withdraws a shadowed spelling from the
      carve-out. Both terms of that expression are pinned by `BP57`, one
      probe each.
  What is left is the IMPORT form alone. `discover_local_detail_decoys`
  catches a local *declaration* of a decoy `Detail` anywhere in the root
  **except the root's own sanctioned module**, which it exempts so the real
  declaration does not shadow itself (`BP54`/`BP55` pin the catch, `BN29`
  the exemption) — and it never catches an *import* of one. Nothing in this
  guard resolves a name; `Detail` is matched by spelling throughout. Tracked
  by **#512**, which covers this and its `GatedDetail` twin as one root
  cause.
- **`Detail` says nothing about its neighbours.** It claims one thing: this
  string came out of a reviewed constructor. E2's declaration sweep covers
  `#[error(`-attributed types plus plain-derive types named `*Error` /
  `*Warning`; **`FfiAddedRecipient` and `FfiWideningReport`
  (`repair/preview.rs`) are neither**, so E2 does not sweep them at all and
  for their `uuid_hex` / `block_uuid_hex` fields the newtype is the ONLY
  declaration-level enforcement. Their sibling `display_name` /
  `block_name` fields deliberately carry **decrypted plaintext** and stay
  `String`. A `Detail` beside a plaintext `String` is correct there, not an
  inconsistency to "clean up".
- **It is a claim about the ASSIGNMENT, not about reachability of every
  runtime string.** "A `String` does not typecheck in the position" is not
  "no runtime text reaches a gated field". No sanctioned constructor takes a
  caller-supplied `String`/`&str`, but `gated` and its siblings take `&impl
  GatedDetail`, and one allowlisted impl — `std::io::Error` — is a *carrier*
  whose `Display` renders whatever it was built from, so
  `detail::gated(&io::Error::other(runtime))` still reaches a gated field
  **from inside the bridge crate**. That is the documented,
  control-corpus-accepted class, not a hole the newtype claims to close.
  Downstream crates cannot do it at all: `GatedDetail` is `pub(crate)` and
  sealed. `error/detail.rs`'s own `Detail` doc comment states this scope.

**The `test-support` hatch is a BUILD-CONFIGURATION guarantee, not a
language one.** `Detail::for_test` mints a `Detail` from arbitrary runtime
text and is absent from shipped artifacts only because Cargo's resolver v2
declines to unify a **dev**-dependency's requested features into a non-test
build. **That precondition is itself now pinned** (#515 C1): the root
manifest is VIRTUAL, so deleting `resolver = "2"` from
[`Cargo.toml`](Cargo.toml) drops Cargo to resolver **1** with only a
warning — and under resolver 1 the three already-sanctioned
`[dev-dependencies]` lines put `Detail::for_test` straight back into
`cargo build --release --workspace`, with every guard, the self-test and
the CI build step all still green (verified by execution). The placement
guard now denies any scanned `[workspace]` that does not resolve to v2,
honouring edition inference so `core/fuzz`'s non-virtual root is not a
false positive.
[`scripts/check-test-support-placement.py`](scripts/check-test-support-placement.py)
denies the manifest line (or feature alias) that would put it back — a
`package = "..."` RENAME inherited from the root's
`[workspace.dependencies]` was a hole there until #515 C2, proven with real
Cargo to enable the feature in a release build while the guard printed OK —
and
`cargo build --release --workspace` in CI catches a production *call* to a
hatch that should not exist — but neither is the compiler refusing to
express the thing. **Which gates are blind, measured not assumed:** with a
production call to the hatch planted in the bridge, `cargo test --release
--workspace` and `cargo clippy --release --workspace --tests` each reported
**0** errors — and those are the two a contributor runs by habit. The three
that caught it: `cargo build --release --workspace` (2), `cargo clippy
--release --workspace` without `--tests` (2), and the rustdoc gate (4).
**Do not quote the rustdoc row without its condition:** rustdoc does not
type-check the bodies of the crate it is *documenting*, and catches this
only because `ffi-py`, `ffi-uniffi` and `desktop/src-tauri` depend on the
bridge, so documenting them builds its rmeta. The same leak in a **leaf**
crate — which both wrapper crates are — scans clean. `cargo build` is why
CI carries a separate non-test build step.

What is genuinely **not** closed — stated precisely, not dropped, because the
single most repeated review finding on this branch was documentation
claiming more coverage than the code delivers:

- **Macro-generated code.** Every rule here reads TEXT, not expanded
  macros: a `macro_rules!`-generated `#[error(...)]` is invisible. Inherent
  to a text-based guard. The `GatedDetail` half of this bullet is NO LONGER
  open — #496 made the trait SEALED (`private::Sealed` in
  [`error/detail.rs`](ffi/secretary-ffi-bridge/src/error/detail.rs), nameable
  only from that file), so a macro-generated or alias-spelled
  `impl GatedDetail for X` outside it is a COMPILE error, not merely an E4
  finding. `E4` stays as defence in depth and to check the other half of its
  rule (an impl inside `detail.rs` must name a type the guard scans).
- **`E3`'s remaining laundering shapes — now WRAPPER-ROOT ONLY.** #500's
  newtype closed every shape below **on the bridge**, in the compiler
  (see the `Detail` paragraph above, including the renaming-import boundary
  on that claim). On the two wrapper roots, whose error types keep
  `String`, they remain open at full strength and pinned by nothing. Read
  the rest of this bullet as "wrapper-root gaps, plus bridge
  defence-in-depth". #488 closed the SIMPLE `let` and
  plain-assignment forms only. Still open and pinned by nothing:
  PATTERN-DESTRUCTURING binds of a gated name (tuple, tuple-struct, struct,
  slice), `if let` / `while let` / `for` bindings, BUILD-THEN-MUTATE through
  a method call (`let mut d = "".to_string(); d.push_str(&format!(..));`),
  the function-PARAMETER case, and DOTLESS LOCAL REASSIGNMENT — `detail =
  <expr>;` in statement position, reassigning a local bound WITHOUT a `let`
  this rule can see (a function parameter, or a type-less `let detail;`).
  `GATED_ASSIGN_RE` requires a RECEIVER DOT before the name (it exists for
  `x.detail = <expr>`, a write to a FIELD); a bare local has no receiver, so
  the regex was never scoped to see it. **Two of these shapes are in daily
  use** — a prior version of this bullet claimed "no live producer in the
  tree today", which #496 found to be wrong and is the same overclaim class
  this branch kept re-finding. **Re-censused in #500, and CORRECTED in the
  final whole-branch review:** the pattern-bind form has **three** live
  bridge producers, not the two an intermediate draft claimed —
  `error/conversions.rs:25` and `:27`, plus `error/detail.rs:343`
  (`VaultError::RepairRejected { detail, .. } => Detail(detail.clone())`).
  That third site is shipped code (`detail.rs`'s `#[cfg(test)]` starts at
  line 448; both re-measured at #729, from a stale 285 and 387) and **this
  branch created it**: #500 replaced the
  `error/vault/mod.rs:558` site the list used to name with a
  `detail::repair_rejection(e)` call, and the bind moved *into* that
  constructor rather than disappearing. It is not a leak — it destructures
  a `core` payload gated by core's own E1 entry (allowlist Section 3,
  `vault/mod.rs — RepairRejected`), inside the one module whose job is
  minting `Detail`. Every other bridge hit of the census grep is test code,
  an `#[error(…)]` attribute, a `use crate::error::{detail, ..}` import
  (`edit/uuid_collision.rs`, new at #1020), a **comment of either form** —
  four plain `//` line comments (one in `repair/orchestration.rs`, three
  in `error/vault/from_core.rs`) plus one `///` doc comment (in
  `error/unlock.rs`), all five shipped rather than test code — or a
  `{detail}` interpolation in an assertion message. None of them a bind.
  ("a doc comment" alone was wrong for four of the five, and is corrected
  rather than generalised away so the split stays reproducible.) On the
  wrapper roots, the figures
  **34** and **37** that stood here are SINGLE-LINE-GREP SUBTOTALS, not
  tree totals — a census that also parses multi-line patterns gives 44 and
  40 (#515 I1). The CONCLUSIONS are unaffected and are what matter: every
  production pattern bind destructures a **bridge** `Ffi*` error, so every
  one binds a `Detail`; the binds of a wrapper's own `String`-typed gated
  field are all inside `#[cfg(test)]` — production count **zero**.
  "Counted exactly" is the phrasing this file flags two bullets earlier as
  how a subtotal gets read as a total. The
  function-parameter form is what every shipped re-wrap site is. All are
  legitimate re-wraps of already-gated values, verified by reading each — but
  "unwatched position in daily use" is a different risk posture from
  "theoretical". What #500 changed is narrow and worth stating exactly: on
  the bridge these positions now carry a `Detail`, so a future producer
  adopting the shape for an ungated value fails to COMPILE; on the two
  wrapper roots it would still be invisible. (The DEFERRED-INIT shape that used
  to share this bullet — `let detail: String;` with the value assigned
  later — is a DIFFERENT gap, and is now closed; see above.) Closing any of
  these needs local dataflow / interprocedural analysis this construction-
  site guard does not do. There is also a documented FALSE POSITIVE,
  fail-closed but worth knowing before reaching for the allowlist: a
  type-annotated legitimate re-wrap (`let detail: String = detail::gated(e);`)
  is itself denied, by the interaction of two rules rather than by design.
- **The `use std::io::Error;` aliasing blind spot**, specific to the NEW
  `io::Error` payload position: the rule matches the type spelled out
  (`io::Error::new(...)`), so an aliased import is invisible to it — the same
  blind spot `E4` has for `GatedDetail`.
- **`E5` covers `format!` only (with its own spellings `format_args!` and a
  rename, since #499), and that scope is a census finding, not a
  claim that `format!` is the only construct CAPABLE of composing a runtime
  string from several parts.** It is not: `push_str`, `write!`/`writeln!`,
  the `+` operator on an owned `String`, and `.join()` can all do the same
  thing, and none of them is a site `E5` inspects — a producer using any of
  them to build a gated-field argument passes silently. Re-running
  `grep -rnE "push_str|write!\s*\(|\.join\s*\(|String::from\s*\("
  ffi/secretary-ffi-py/src ffi/secretary-ffi-uniffi/src` today returns
  zero live composition sites. Every hit is one of three kinds (the hit
  counts given here went stale twice, so since #1018 none is given):
  `String::from\s*\(` matching as a substring of `SecretString::from(`; a
  `.join(...)` on a path — `Path::join`, not `str`/`String` `.join()` —
  every one inside `#[cfg(test)]`; and the module doc comment of
  `ffi/secretary-ffi-py/src/detail.rs`, which names these very constructs,
  i.e. the census matching its own prose. Outside that doc comment
  `push_str` / `write!` / `writeln!` do not appear at all; `+` string
  concatenation isn't census-able by grep and is named here on its
  construction merits alone.
  Separately, `.to_string()` — which by itself only ever RENDERS one value —
  IS censused across every production receiver in both wrapper crates: the
  receiver is always one of two shapes that cannot carry runtime secret
  content, an already-gated bridge error type's `Display` or a compile-time
  string literal. Leaving all five constructs out of `E5`'s scope is a
  reviewed, point-in-time decision, not a structural guarantee — if any
  census stops holding, `E5` widens to cover it. **Two spellings of
  `format!` itself evaded it until #499** (found in #496, no live
  producer): a macro RENAME (`use std::format as fmt2;` then
  `fmt2!(...)`), the same alias blind spot `E4` has, and
  `std::fmt::format(format_args!(..))`, which is what `format!` expands
  to. `format_args!` is now confined exactly like `format!`. A renamed call
  site has no spelling to match, so the RENAME (`format as` /
  `format_args as`) is the finding, in every wrapper file INCLUDING the
  sanctioned `detail.rs`, where a `pub(crate) use` would re-export the
  macro crate-wide. A `macro_rules!` wrapping `format_args!` there does the
  same without the word `as`, so `detail.rs` may not define one at all
  (`WP13`-`WP16`, `WN5`). `E5` also SKIPS `#[cfg(test)]` spans — the
  `format!("{err}")` test assertions in ffi-uniffi's `errors/vault.rs` and
  `errors/unlock.rs` and in ffi-py's `errors.rs` depend on that, and `WN3`
  is the only thing pinning it.
- **`E3`'s signature gate, and the two decoy classes it is matched by
  spelling against.** The `&str` half is CLOSED (#496 opened it, #504 closed
  it), and is kept here because prior versions of this file called it open.
  The sanctioned-constructor registry now reads SIGNATURES, not just names —
  before that it was self-authorising, deriving its allowlist from the very
  file it constrains, so one `pub(crate) fn passthrough(x: &str)` added to a
  `detail.rs` sanctioned an arbitrary runtime string at every call site with
  the guard green. Every parameter type must now sit in `SAFE_PARAM_TYPES`.
  **`STR_PARAM_CTOR_EXCEPTIONS` IS NOW EMPTY** (#504). A prior version of
  this bullet read: "it pins two ffi-py constructors (`fingerprint_mismatch`,
  `uuid_prefixed`) … nothing verifies what the two existing ones are
  passed." That is false — both now take `&Detail`, so their inputs are
  gated by TYPE rather than by a point-in-time review claim, and the set is
  `frozenset()`. Any `&str`-taking constructor added to a `detail.rs` from
  here on fails the guard until someone deliberately re-populates it, which
  is a **higher-weight decision than any allowlist row**: a name there
  re-admits an arbitrary runtime `&str` at *every* call site of that
  constructor, present and future, with no per-site key to re-review.
  **EVERY `SAFE_PARAM_TYPES` member is matched by SPELLING and none is
  resolved** — a prior version of this bullet said "two members", which was
  the overclaim, and #515 closed the gap it hid. `&Path`,
  `&std::path::Path`, `ErrorKind`, `io::ErrorKind`, `std::io::ErrorKind`
  and `&secretary_core::vault::VaultError` had NO withdrawal behind them,
  so a wrapper root could decoy any of them; verified by execution against
  the REAL scan, `pub(crate) struct Path(pub String)` plus
  `fn launder(p: &Path) -> String` in a wrapper's own `detail.rs` laundered
  an arbitrary runtime String into a gated field with ZERO findings. The
  withdrawal set is now DERIVED from `SAFE_PARAM_TYPES` itself
  (`SHADOWABLE_PARAM_IDENTS` / `discover_shadowed_param_idents`), so a
  future member brings its own identifiers and cannot be forgotten; `WP12`
  pins it. The two SPECIFIC withdrawals are kept alongside it because they
  alone carry the `owns_detail_type` exemption the bridge's real
  `struct Detail` needs: a locally declared `struct/enum/union/type Detail`
  withdraws `Detail`/`&Detail` (`WP8`, `WP10`) and a locally declared
  `trait GatedDetail` withdraws `&impl GatedDetail` (`WP11`, #504 review
  R3), **both suppressed by that same flag**, so flipping it `True` on a
  wrapper root re-opens two decoy classes, not one. Both share
  one residual, verified by execution: an IMPORT evades them in either
  spelling — the decoy declared in a sibling file of the same crate and
  `use`d into the sanctioned module leaves the laundering constructor
  sanctioned and the whole scan green.
- **`E3`'s shape 5 is CLOSED** (#497, closed by #500) — it is listed here
  because prior versions of this file called it open. It accepted an
  ARBITRARY single-hop receiver on the wrapper roots — `<anything>.detail`,
  not just a bridge DTO — and the recorded justification ("the source is a
  bridge DTO whose fields `E2`/`E3` gate") was a property of the four LIVE
  sites, not of the shape the rule accepts. #500 moved all four onto
  `detail::project(...)`, so the acceptance had zero users and
  `ScanRoot.allow_field_access` is now `False` on every root; `WP7` pins the
  denial. Re-enabling it needs live sites and a fresh review. Its two
  narrowings stay pinned while it is off (#508, closed **in code**): `WP1`
  (final-segment test) and `WP3` (one hop only) run with the flag forced on
  through `scan_wrapper_control`'s `allow_field_access` override, and `WN6`
  requires that forced run to ACCEPT `a.uuid_hex`, so an override that
  stopped reaching E3 reds instead of leaving both denying at the flag.
- **`&'static str` is not leak-proof, and several rules lean on it.** Safe,
  stable Rust mints one from runtime data via `Box::leak(s.into_boxed_str())`
  or `String::leak()`, and `#![forbid(unsafe_code)]` does not stop either. So
  a `&'static str` in a gated position — `SAFE_PARAM_TYPES`, a sanctioned
  constructor's `context`/`field`/`advice`, a `core` payload's map-level
  hint — DISCOURAGES a runtime string rather than making one
  unrepresentable. **A prior version of this bullet closed with "Every live
  site passes a literal; nothing enforces it." Both halves were false**, and
  both are corrected rather than softened (#498's cheaper half, landed in
  #500):
    - *"Nothing enforces it"* is now wrong for **one** position: `E3`
      requires every HINT-POSITION argument at a sanctioned `detail::*` call
      site to be a string-literal TOKEN, not merely an expression of
      `&'static str` type. Hint positions are derived from each
      constructor's own signature, so the check cannot drift from a
      hand-maintained name list. `BP52` pins the `Box::leak` attack;
      `BN30`/`BN31`/`BN32` pin that plain, raw-string and multi-line
      literals still pass. It is still nothing at all for a `core` payload's
      map-level hint (E1 sees the declaration, never the producer).
    - *"Every live site passes a literal"* is wrong **by six that rule E3
      can see — and by nine in the tree**. Both figures were re-derived by
      grep in the final whole-branch review, where the bare "six" was found
      to state an E3-visible subtotal as if it were the tree total — the
      same overclaim class, in the one bullet this branch rewrote *because
      both its halves were previously false*. Of the **six E3 sees**, FIVE
      pre-date this work; the sixth, `array32_from_vec_into`, was created
      by that work (PR #515, merged as `9c187946`) and inherits the forwarding shape
      verbatim from the by-value `array32_from_vec` it replaced and
      deleted. (#523's first attempt repointed the dangling `9cad5b3c` at
      `2e6dd764`/#520, which is wrong and self-contradicting: `git show
      2e6dd764^:…/namespace/mod.rs | grep -c 'fn array32_from_vec_into'`
      returns 2, so the function already existed in #520's parent, and
      `git log --all -S` puts its introduction in `9c187946`. The giveaway
      is two sentences down — `3775ef5` is `9c187946`'s parent, i.e. the
      merge-base of the branch that actually created it.) A prior version
      said all six pre-date it and cited `git show
      3775ef5:` as confirmation — that command DISPROVES it (`grep -c 'fn
      array32_from_vec_into'` on the merge-base file returns 0), the same
      overclaim class this section keeps re-finding (#515 I3):
      `error/detail.rs`'s own internal re-forward, plus five in
      `ffi/secretary-ffi-uniffi/src/namespace/mod.rs` (`uuid_from_vec`,
      `array32_from_vec_into`, `uuid_from_vec_at`, `array32_from_vec_at`,
      `uuid_from_vec_nested_at`), each forwarding its *own* `&'static str`
      parameter one hop. Every production call site of those six enclosing
      functions passes a literal (read at #500; the `field` argument of every
      call re-read at #1018); the six are recorded as individually justified
      allowlist entries (Section 5) rather than waved through by a wider
      rule. The **three E3 cannot see** are in
      `ffi/secretary-ffi-py/src/errors.rs` — `uuid_array_or_value_error`,
      `indexed_uuid_array_or_value_error` and `array32_into_or_value_error` —
      forwarding their own `field: &'static str` into
      `crate::detail::arg_len` / `indexed_arg_len` in
      `PyValueError::new_err(...)` **argument** position.
      `_hint_args_are_literal` is reachable only from `initializer_is_gated`,
      so E3 never inspects them: no finding, no Section 5 row, and their call
      sites sit outside the "every call site passes a literal" claim, though
      the #1018 re-read found a literal at each. The doc comments on the
      first two do record a by-hand review, so this is a **scope error, not
      an unreviewed hole** — and it is the same argument-position blindness
      **#498** owns structurally.
  This **watches** the door, it does not remove it, and two evasions of the
  Section 5 entries scan clean today: a caller-side
  `uuid_from_vec(b, e.to_string().leak())` (no `format!`, so `E5` has nothing
  to say either) and a CHAIN — a new pass-through wrapper creates no
  gated-field construction site, so it produces no finding at all. Section
  5's "re-verify when a call site is added" still has **no mechanical
  hook** for a caller in ANOTHER file: the entry is keyed on text inside
  the helper, which that caller does not change. What #515 DID close is the
  same-file half, which was worse and undocumented: the E3 allowlist key
  carried no notion of WHERE the expression sat, so each Section 5 row
  exempted its expression text **anywhere in a 1000+-line file** while its
  justification was a property of one enclosing function. A second producer
  in `namespace/mod.rs` minting a runtime `&'static str` via `Box::leak`
  and calling `detail::arg_len(field, 16, bytes.len())` — the exact `BP52`
  attack — scanned with ZERO findings, and denies now that the key is
  scoped to the enclosing `fn`. **#498 stays OPEN** for the structural fix (a
  closed `enum Context` / `enum ArgField`), which is the only thing that
  would make a leaked `&'static str` unrepresentable.
- **The out-of-root `io::Error` mint.** `cli/src/daemon/vault.rs`'s
  `notify_start_to_sync_error` synthesizes a `std::io::Error` from a runtime
  string in a tree no scan root covers (it was `cli/src/daemon.rs:424`
  before #122 split that file). The shape is
  `std::io::Error::other(err.to_string())` over a `notify::Error` — **not a
  `format!`**, which is what this bullet and the guard's own `#494` register
  both said until the final review re-read the file (`cli/src/daemon/`
  contains zero `format!`). The gap is identical either way: E3 gates the io
  payload argument, and nothing gates it out of root. Not a live exposure —
  the bridge imports only `secretary_cli::{state, pipeline}`, never
  `daemon` — but tracked by **#494**, and dropped from this list entirely in
  an earlier draft.

What #496 CLOSED, all fail-open holes in the guard's own wiring rather than
in any scanned source: a scan root whose path moved contributed zero files
silently (`Path.rglob` does not raise), so the bridge and both wrapper roots
could go unscanned with CI green; three of `roots.py`'s five rule flags were
read by nothing, so `E3`/`E4`/`E5` could each be switched off tree-wide with
`--self-test` green; the permissive `#[cfg(...test...)]` matcher was used as
a SKIP LIST by `E2`/`E3`/`E5`, where an over-match is fail-OPEN, so
`#[cfg(not(test))]` or any `#[cfg_attr(test, ...)]` silenced a violation in
one line; a raw C string (`cr#"a " b"#`, Rust 1.77+) desynced the lexer and
blanked the rest of the file; and a typo'd `ControlExpectation` key silently
degraded a control to "something fired".

**Open issues against this guard**, so the list above can be cross-checked
against the tracker rather than trusted: **#494** (the out-of-root
`cli/src/daemon/vault.rs` `io::Error` mint), **#498** — its cheaper half
landed in #500, its **structural half stays open** and must not be written
as closed — **#502** (`desktop/src-tauri` builds its own
`AppError { detail: String }` outside every scan root), **#510**
(`Path.rglob` does not recurse symlinked directories — invisible to EVERY
rule), **#512** (a renaming import defeats the `Detail` newtype's E2 credit
— the guarantee is per declaration, not per root; covers the `GatedDetail`
trait twin as one root cause), and **#517** (`E6` and the derived
`SHADOWABLE_PARAM_IDENTS` set carry E4's alias/macro blind spots, and
unlike `GatedDetail` there is no `Sealed` equivalent for a tuple-struct
constructor — same root cause as #512).
**#501** is closed **in code** by #879: `test.yml` runs ffi-py's pytest
suite, and `ci wiring` pins that step. **#874** is closed **in code**:
`payload_guard/discovery.py` (1012 lines after #495) moved its span
machinery, alias/const discovery and `Detail` decoy discovery out verbatim
to `scopes.py`, `alias_const.py` and `decoys.py`.
**#499** is closed **in code** (see the `E5` bullet above). **#509** is
closed **in code** for its `let` form: a `let` whose bound name is a gated
TYPE spelling (`let String = ..`) is now an `E3` finding
(`payload_guard/rules/e3_type_binding.py`), since arm 3 reads a bare
`String` as a declaration's type position and cannot tell a local of that
name apart. **#883** closed the rest **in code**: the check reads pattern
spans, so a `fn` or closure parameter, a `match` / `for` binding and a name
inside a `let` pattern are findings too. What the span finder cannot reach
is LIMITS shape (e) in the guard. **#495** is closed **in code**: the
`use`-tree / foreign-name parser, `foreign_use_names` included, moved
verbatim to `payload_guard/use_tree.py`. **#506** is closed **in code**:
`check-test-support-placement.py` (1810 lines by then) is a thin entry
point over a `scripts/placement_guard/` package, a verbatim move except
`scan`, `run_real_scan`, `self_test` and `REPO_ROOT` (re-anchored one
directory deeper), and an unreadable or non-UTF-8
`Cargo.toml` is now a `DENIED:` line rather than a traceback. **#514** is
closed **in code**: the placement guard's discovery denies a directory
symlink no scan root reaches, and a directory it cannot list, where `rglob`
dropped both silently, and skips `target` only as Cargo's
`<manifest dir>/target` build dir rather than as any path component. #510,
the same symlink gap in `payload_guard`, stays open. **#516** is closed
**in code**: BP57's wiring probes run `run_real_scan` over a temporary copy
of the four scan roots, never the live tree, and step 2's decoy is a braced
`struct Detail { .. }`, because the tuple-struct spelling contains
`Detail(`, which `E6` reds by itself, so step 2 stayed green with its
`discover_local_detail_decoys` term severed (measured).
**#505** (`DEFAULT_ROOTS` completeness now DERIVED from the root manifest's
`[workspace] members`), **#507** (`lexer.py`'s dangling `BP46` citation
corrected to `BP45`) and **#511** (control-label uniqueness now checked on
BOTH guards) are closed **in code** by #515, alongside that review's six
substantive findings: the `resolver = "2"` precondition is denied when
absent, a workspace-inherited `package = "..."` rename can no longer
smuggle the feature onto a normal edge, EVERY `SAFE_PARAM_TYPES` member
carries a decoy withdrawal, the deny-polarity alias pass no longer inherits
the permissive `#[cfg]` skip, `E3`'s argument splitter no longer
mis-indexes on an unpaired `>` (and gates on ARITY), and an `E3` allowlist
key is scoped to its enclosing FUNCTION rather than exempting its text
file-wide. **#497**, **#503** and **#504** are closed **in code** by #500
and are described above as closed; the GitHub issues may still read OPEN, because
this repo cites fixes as `(#N)` and never `Closes #N`, so an issue outlives
its fix until a human closes it — cross-check the *substance* against the
code, not the issue state.

The same register lives in the guard's own `OPEN ISSUES` block
([`scripts/check-error-payload-hygiene.py`](scripts/check-error-payload-hygiene.py)),
with one clause each. That is a **deliberate two-site register** — a
maintainer reading only the guard should not have to reconstruct it from
prose — so filing or closing one means editing **both**.

Read that file's LIMITS section for the authoritative, current version of
the gap DESCRIPTIONS — this section summarizes them and will drift if the
guard changes without a matching edit here.

### Memory hygiene: zeroize discipline

Every secret-bearing byte string is wrapped in `Sensitive<T>` or `SecretBytes` ([core/src/crypto/secret.rs](core/src/crypto/secret.rs)) — both derive `Zeroize, ZeroizeOnDrop`. Composite types (`IdentityBundle`, `UnlockedIdentity`, `Mnemonic`) drop their secret fields in source order.

**Which constructor a new secret-bearing local needs depends on what sits between its fill and its wrap.** A secret slot is dirty between its last write and its wipe. Three exit classes can leave a function inside that window, and a trailing `.zeroize()` statement covers none of them: **E1** an unwinding panic, **E2** a `?` on a fallible call after the fill, **E3** an explicit `return Err(...)` after the fill.

- **If a fallible or panicking call sits between the fill and the wrap** — an Argon2/HKDF derivation, a bridge call, a foreign-runtime accessor call (`PyBytes::new` et al. can panic), decoding into a fixed-size array behind a length check that can fail — **wrap first, fill through the wrapper**: `Sensitive::try_build(init, |slot| { /* fallible fill; last expr is Result<(), E> */ })`, or `Sensitive::build(init, |slot| { /* infallible fill */ })` if it truly cannot fail (e.g. `rng.fill_bytes`). `Drop` then wipes on every exit — return, `?`, or unwind — with no statement for control flow to skip. **This is the lead choice for any new secret-bearing local live across a fallible call.**
- **Only when the fill is provably adjacent** — nothing panicking or fallible intervenes before the wrap — does the older `let mut stack_var = ...; let s = Sensitive::new(stack_var); stack_var.zeroize();` trailing-wipe form remain correct, and it stays the pattern at sites like `crypto::kem::decap`'s intermediate copies and most `vault::block`/`sync` key-extraction sites. Don't convert a provably-adjacent site to `build`/`try_build` "for consistency" — that's unjustified churn on frozen-adjacent crypto code (design spec for #513, §6). (One adjacent site — `unlock::create_vault_unchecked`'s `ibk` — was converted anyway during #513, but that was a pre-authorised opportunistic call recorded in the design spec at the time, not a "for consistency" cleanup made after the fact; see the memo's "A 50th conversion" note. That distinction is the rule, not an exception to it.)
- **If the secret is incrementally built from several byte slices** (e.g. an HKDF `ikm` concatenating multiple shared secrets) — use `SecretBytes::concat(&[a, b, c, ...])` (#524), not `build`/`try_build`. Wrapping first covers a panic during the fill but **not a reallocation**: if a hand-written capacity is ever wrong, a growing push reallocates, and the allocator frees the *old* buffer unwiped while `Drop` only ever wipes whatever buffer the `Vec` points at when it drops — the new one. `concat` derives capacity and performs every push from the same slice list in one function, so the two cannot drift and no reallocation can occur. Don't "simplify" a `concat` call back to `try_build` — that reintroduces exactly this hazard.
- **If a secret must cross a foreign serialisation boundary** (encoding a `SecretString`/`SecretBytes` into `ciborium::Value`, or parsing untrusted CBOR back into one) — the two hazards above (fill-then-wrap, incremental-build realloc) don't cover this case, because the foreign type's own allocator, not this crate's fill logic, is what's under-controlled. Two mechanisms, matched to which side owns the allocation (#547, #548):
  - **We own the allocation (encoding a secret out)** — prefer a **borrowing mirror** over copying into the foreign type. `CanonicalValue`/`CanonicalMap` ([core/src/vault/canonical/value.rs](core/src/vault/canonical/value.rs)) is a borrowing mirror of the CBOR subset the vault format uses: every leaf borrows straight out of a `SecretString`/`SecretBytes` (`Text(&'a str)`, `Bytes(&'a [u8])`) instead of copying into an owned `ciborium::Value::{Text,Bytes}`, and `CanonicalMap` sorts its keys by `(key.len(), key.as_bytes())` read straight through the borrowed `&str`s, so **no key buffer is ever materialised** (the sort does allocate a small `Vec<usize>` index permutation — pointers and lengths, never key bytes; "allocation-free" overstated it, and `value.rs`'s own module doc has the precise wording) — which matters when the keys themselves are decrypted plaintext (record field names). A copy that never exists needs no wipe and can't be missed by a future caller; elimination is strictly stronger than the wrap below wherever it's achievable.
  - **The foreign type owns the allocation (a parser's output)** — you can't eliminate that copy, only wipe it. `SecretValueTree`/`SecretEntries` ([core/src/cbor/secret_tree/](core/src/cbor/secret_tree/)) wrap a parsed `ciborium::Value` (or entry list) and recursively zeroize `Bytes` and `Text` through `Array`/`Map`/`Tag` on `Drop`, covering the parser's own allocation on every exit — including an early `?` or an unwinding panic — that a bare `Value`'s ordinary drop does not. **What this does not claim:** freed heap is not observable from safe Rust, and a reallocation `ciborium`'s parser performed internally, before the wrapper ever sees the value, predates the wrapper and is not covered. `SecretValueTree` covers the buffer the tree points at when it drops — a value cloned *out* of the tree beforehand is an ordinary, unwiped allocation from that point on. The parser's *scratch* buffer (as opposed to the tree it builds) is a separate gap, closed by `cbor::scratch::from_secret_reader` ([core/src/cbor/scratch.rs](core/src/cbor/scratch.rs)), which owns `ciborium`'s `[0u8; 4096]` staging buffer and wipes it on every exit; five secret-bearing decode sites route through it and the two that do not each say why in source (it was six until #569 path 2 deleted the manifest encoder's `unknown_value_inner`, whose re-parse was the sixth — note the grep that `scratch.rs`'s doc comment names returns six ROWS against five call sites, the sixth row being that doc comment itself). What that does NOT close is the parser growing a payload buffer from capacity 0 above 4 KiB, freeing unwiped prefixes as it doubles (#570).

  See `docs/manual/contributors/memory-hygiene-audit-internal.md`, "Resolved: canonical-CBOR codec-boundary residue (#547, #548)" for the full six-copy trace this pair of mechanisms closes and the four production `SecretValueTree`/`SecretEntries` roots (`record`, `block`, `bundle`, `manifest`); its own "Resolved: cbor-residue-closeout follow-up" section (#561, #565–#569) covers what a later slice closed on top of it (#570 is named there too, but deliberately documented rather than closed) — the `re_encoded` re-check buffer is no longer on that memo's open list; `UnknownValue` having no `Zeroize` impl still is. A third section, "Resolved: manifest-closeout (#571, #569 path 2)", covers the last two encode-side residues: the bundle encoder returning `SecretBytes` and the manifest encode path borrowing rather than copying. Read its "what this does not claim" paragraph before citing either — #571 pins a TYPE and performs no new wipe, and #569 path 2's elimination is ENCODE-side only, leaving manifest DECODE still cloning every `block_name` into a plain, non-zeroizing `String`.
- **If a function's output is *always* secret** (a canonical encoding of decrypted
  content, an AEAD body) — return the wrapper, don't ask callers to apply one.
  `record::encode` / `block::encode_plaintext` / `encode_manifest` return
  `SecretBytes`, and `encrypt_manifest_body` takes `&SecretBytes` (#558, #565).
  A `SecretBytes::new(f()?)` at a call site is deletable with the whole suite
  green — verified by execution — because the derive gives no observable
  signal. Moving the wrapper into the return type makes the deletion a compile
  error. Note the boundary: this is right where the output is *always* secret,
  and wrong for a general primitive. `aead::encrypt` deliberately still takes
  `&[u8]`, because its plaintext genuinely is not always secret — the RFC-vector
  KATs encrypt literals.

**#513/#518/#503 are code-complete (2026-08-11); the tracker issues stay open per the `(#N)`-not-`Closes #N` convention noted elsewhere in this file.** A 101-site census across `core/src` and all three FFI crates found 49 real windows (9 core, 3 ffi-uniffi — the `device_secret` sites #513 originally named — 37 ffi-py) plus a thirteenth stack-residue gap the 2026-05-02 audit had itself missed, and closed all of them — **50 sites in total**, not 49: one further `core/src` site (`create_vault_unchecked`'s `ibk`) was classified ADJACENT, not WINDOW, but converted anyway, pre-authorised opportunistically by the design spec (see the bullet above and the memo's "A 50th conversion" note).

**Do not read that as "50 sites now call `Sensitive::build`."** Only **12** production sites use the new constructor pair (6 `core`, 3 ffi-py, 3 ffi-uniffi). The other 38 — including all 37 ffi-py sites and both #518 fixes — were closed by moving an *existing* `SecretBytes::new` / `SecretString::new` / `Sensitive::new` **earlier**, so the value is wrapped before the call that could panic. For a `Vec<u8>`/`String` argument that arrives already filled, "wrap before **filling**" is the wrong description twice over; what changed is wrap-before-**use**. The memo's per-row "Fixed in" column names the actual mechanism per site — prefer it over any summary, including this one.

**Two later corrections, each falsifying something an earlier version of this section asserted.** (1) A **fourteenth** gap: `from_canonical_cbor`'s `ml_kem_768_sk_bytes` / `ml_dsa_65_sk_bytes` stayed `Option<Vec<u8>>` while their X25519/Ed25519 siblings became `Sensitive`, so an early `?` at any preceding struct-literal field freed a 2400-byte ML-KEM-768 decapsulation key and an ML-DSA-65 secret key to the allocator unwiped — and the comment at that site asserted the opposite. Like the thirteenth, it was invisible to the census because the census greps for `.zeroize()` calls and these never had one: **"has no wipe to find" is its own search, not a corollary of the grep.** (2) The census's four scan roots are not the repo. `desktop/src-tauri/src` sat outside all of them and held two genuine E1 windows — the master password (`secret_arg.rs`) and revealed field plaintext (`reveal.rs`) — now converted; `cli/src` has none. A grep-driven census inherits the blind spots of BOTH its pattern and its roots, and neither is visible from inside it.

`zeroize::Zeroizing<T>` — the fix #513 originally suggested — was **considered and rejected**: `zeroize` 1.8.2 derives `Debug` on it (forwards to the inner value, so a stray `{:?}` prints the secret) and a derived, variable-time `PartialEq` — both properties `Sensitive<T>`/`SecretBytes`/`SecretString` deliberately omit. Full per-site table, the two `catch_unwind` citations proving neither FFI boundary kills the host process on panic, and the corrected gap count: [`memory-hygiene-audit-internal.md`](docs/manual/contributors/memory-hygiene-audit-internal.md), "Panic- and error-safe secret slots." One residual is explicitly **not** fixed by this pass and tracked as **#519**: `ffi/secretary-ffi-uniffi`'s four secret accessors (`take_secret`/`take_phrase`/`expose_text`/`expose_bytes`) have no Rust-side wipe at all — lowering happens in UDL-generated code this crate doesn't own, so there is no local to wrapper-type; needs a custom UDL type with hand-authored `Lower`/`Lift`, or upstream support.

**`RecordFieldValue` is zeroize-typed** as of PR #16: `Text(SecretString)` and `Bytes(SecretBytes)` (both `Zeroize, ZeroizeOnDrop`). The previously-unzeroized `Text(String) / Bytes(Vec<u8>)` form has been retired. Don't add new secret-bearing fields to `Record` / `RecordField` without thinking about whether they should be zeroize-typed — and don't widen the existing fields' lifetimes (e.g. by stashing them in caches, hash maps, or async closures) without weighing the same tradeoff.

### Internal audit memos

Phase A.7's internal hardening track produced three contributor-facing memos in [docs/manual/contributors/](docs/manual/contributors/):

- [`differential-replay-protocol.md`](docs/manual/contributors/differential-replay-protocol.md) — cross-language decoder-agreement contract used by the fuzz harness.
- [`side-channel-audit-internal.md`](docs/manual/contributors/side-channel-audit-internal.md) — constant-time-sensitive call sites + upstream-crate assumptions for the paid external reviewer.
- [`memory-hygiene-audit-internal.md`](docs/manual/contributors/memory-hygiene-audit-internal.md) — wrapper discipline + drop ordering + the stack-residue gaps fixed in commit `6054185` (twelve; a thirteenth found and closed, along with every panic/early-return-unsafe secret slot across `core` and all three FFI crates, on 2026-08-11 — #513/#518/#503).

Together these are the **principal handoff documents** for the paid external review. When you change a secret-handling code site or a constant-time-sensitive comparison, re-read the relevant memo's section first to make sure the change preserves the documented invariants.
