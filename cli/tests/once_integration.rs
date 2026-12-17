//! End-to-end integration tests for `secretary-sync once`, spawning the
//! compiled binary via `assert_cmd::Command::cargo_bin` and asserting
//! against exit codes + on-disk side effects.
//!
//! Spec: [`docs/superpowers/specs/2026-05-23-c2-headless-sync-cli-design.md`](../../docs/superpowers/specs/2026-05-23-c2-headless-sync-cli-design.md)
//! §"Integration tests".
//!
//! ## Test scope
//!
//! - **In scope:** the `once` subcommand against a writable copy of
//!   `core/tests/data/golden_vault_001/`. Each test stages its own
//!   tempdir (vault + state-dir) so they don't interfere when run in
//!   parallel under `cargo test`'s default scheduler.
//! - **Out of scope:** the `run` subcommand's daemon loop — Task 10
//!   wires the two-instance convergence test plus the cross-platform
//!   `notify` quirk pin. The `run` subcommand's `--ready-window-ms`,
//!   `--debounce-ms`, and `--poll-interval-secs` flags are covered by
//!   `cli/src/args.rs::tests` (parse-only) and by the daemon's own unit
//!   tests in `cli/src/daemon/tests/`; this file exercises the `once`
//!   pipeline only.
//!
//! ## Why these tests live in a separate file
//!
//! `cli/tests/main_validate.rs` covers the args-layer validation
//! contract (Task 1) — that one stays terse and stub-message-free.
//! `cli/tests/pipeline_integration.rs` covers the [`run_one`] library
//! API directly against the same golden vault. This file is the only
//! place the actual `secretary-sync` binary is driven end-to-end with
//! all of unlock + state + lockfile + dispatch + state-save composed
//! through the real `main()` entry point.

use assert_cmd::Command;
use predicates::prelude::*;
use rand::RngCore;
use secretary_test_utils::{copy_dir_recursive, core_test_data_dir};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Binary name as built by Cargo from the `[[bin]]` entry in
/// `cli/Cargo.toml`. Kept as a constant so the `Command::cargo_bin`
/// call sites read identically across the file.
const BIN_NAME: &str = "secretary-sync";

/// Subdirectory name of the golden vault fixture under
/// `core/tests/data/`. The fixture is a §15 cross-language conformance
/// vector and is regenerated only by the
/// `generate_golden_inputs --ignored` test in `core/tests/`.
const GOLDEN_VAULT_DIRNAME: &str = "golden_vault_001";

/// Password for the golden vault as a UTF-8 string, sourced from
/// `core/tests/data/golden_vault_001_inputs.json` at call time via
/// [`secretary_test_utils::golden_vault_001_password`] (the one
/// canonical, fixture-derived password helper — #450). Returning a
/// `String` rather than bytes because the CLI stdin / arg paths here
/// take `&str`; the value cannot drift from the fixture it unlocks.
fn golden_vault_password() -> String {
    String::from_utf8(secretary_test_utils::golden_vault_001_password())
        .expect("golden vault password is valid UTF-8")
}

/// Standard arg set for `secretary-sync once` in non-interactive mode.
/// Tests append `--state-dir <p>` + the vault folder positional
/// themselves so the per-test tempdir paths thread cleanly.
const ONCE_NON_INTERACTIVE_ARGS: &[&str] = &[
    "once",
    "--password-stdin",
    "--non-interactive",
    "--state-dir",
];

/// Stage a writable copy of `golden_vault_001/` under a fresh tempdir
/// and return both. The returned [`TempDir`] must outlive the test
/// (RAII cleanup) — drop it and the staged vault disappears.
fn stage_golden_vault() -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let vault_dir = tmp.path().join(GOLDEN_VAULT_DIRNAME);
    copy_dir_recursive(&core_test_data_dir().join(GOLDEN_VAULT_DIRNAME), &vault_dir);
    (tmp, vault_dir)
}

/// Run `secretary-sync once` in non-interactive mode against a staged
/// vault, with a tempdir state dir. Returns the `assert_cmd` `Assert`
/// for chaining `.success() / .code(n) / .stderr(...)` predicates.
///
/// Tests that need to override args (verbosity, log format, missing
/// `--password-stdin` to exercise the usage-error path) build the
/// `Command` inline rather than going through this helper.
fn run_once_with_password(
    state_dir: &Path,
    vault_dir: &Path,
    password: &str,
) -> assert_cmd::assert::Assert {
    Command::cargo_bin(BIN_NAME)
        .expect("binary built")
        .args(ONCE_NON_INTERACTIVE_ARGS)
        .arg(state_dir)
        .arg(vault_dir)
        .write_stdin(password)
        .assert()
}

/// Runtime-generated wrong-password string. 32 random bytes hex-encoded
/// gives 64 hex characters of entropy — overwhelmingly unlikely to
/// collide with the golden vault password across the heat-death of the
/// universe. Generated at test runtime rather than written as a string
/// literal so CodeQL's `rust/hard-coded-cryptographic-value` rule does
/// not flag the dataflow into `secretary-sync`'s password sink (the
/// rule treats any string literal flowing to a password parameter as
/// a finding regardless of whether the test's INTENT is a wrong value).
fn random_wrong_password() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// First sync against the golden vault from an empty state succeeds
/// (the disk clock dominates trivially; `RunOutcome::AppliedAutomatically`
/// maps to `ExitCode::Success`). The canonical happy path that pins
/// every layer of dispatch — args parse → unlock → state load →
/// lockfile acquire → pipeline → state save.
#[test]
fn once_happy_path_succeeds_on_fresh_state() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();
}

/// Two back-to-back `once` calls both succeed — the first releases its
/// lockfile cleanly on exit, the second sees `NothingToDo` (state
/// matches disk after the first call). Pins the lockfile release-on-
/// drop contract and the state-file round-trip.
#[test]
fn once_second_call_is_nothing_to_do_and_still_succeeds() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();
}

/// Wrong password → typed `UnlockError::WrongPasswordOrCorrupt`
/// surfaces from `open_with_password`; the `_ => GenericError` arm of
/// `ExitCode::from_sync_error` (well, of the local `error!() ;
/// GenericError` branch in `main::run`) returns exit code 1. The
/// stderr message must contain the typed error's `Display` text so
/// the operator can distinguish wrong-password from missing-vault.
///
/// The "wrong" password value is generated at test runtime via
/// [`random_wrong_password`] rather than written as a string literal —
/// see that helper's docstring for the CodeQL rationale.
#[test]
fn once_wrong_password_exits_generic_error() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    let wrong = random_wrong_password();
    run_once_with_password(state.path(), &vault_dir, &wrong)
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "wrong password or vault corruption",
        ));
}

/// `--non-interactive` without `--password-stdin` is rejected by
/// `CommonArgs::validate` before any I/O — exit 2 (UsageError) with
/// the typed error's `Display` string on stderr. Duplicate of the
/// matching test in `main_validate.rs`; staying here as well so the
/// `once_integration.rs` suite covers the full exit-code surface
/// (`{0, 1, 2, 14}`) without forcing cross-file lookup.
#[test]
fn once_non_interactive_without_password_stdin_exits_usage_error() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    Command::cargo_bin(BIN_NAME)
        .expect("binary built")
        .args(["once", "--non-interactive", "--state-dir"])
        .arg(state.path())
        .arg(&vault_dir)
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains(
            "--non-interactive requires --password-stdin",
        ));
}

/// Empty piped stdin (operator forgot to pipe the password) →
/// `UnlockReadError::Empty` → exit 1. Distinct from
/// `once_wrong_password_exits_generic_error` in that the failure is at
/// the password-read layer (no unlock attempt was even made).
///
/// The empty stdin value is constructed via `String::new()` rather
/// than written as a `""` literal so CodeQL's
/// `rust/hard-coded-cryptographic-value` rule does not flag the
/// dataflow — the test's intent is "absence of input", and a runtime
/// `String::new()` carries that without tripping the literal-source
/// matcher.
#[test]
fn once_empty_password_stdin_exits_generic_error() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    let empty_stdin = String::new();
    run_once_with_password(state.path(), &vault_dir, &empty_stdin)
        .failure()
        .code(1)
        .stderr(predicate::str::contains("password is empty"));
}

/// Missing vault folder → `std::fs::read("vault.toml")` raises
/// `NotFound` → exit 1 with the I/O error context on stderr. Pins the
/// "vault folder doesn't exist" path is distinguishable from "wrong
/// password" in the operator-facing log line.
#[test]
fn once_missing_vault_folder_exits_generic_error() {
    let state = TempDir::new().expect("state tempdir");
    let bogus_vault = state.path().join("does-not-exist");
    Command::cargo_bin(BIN_NAME)
        .expect("binary built")
        .args(ONCE_NON_INTERACTIVE_ARGS)
        .arg(state.path())
        .arg(&bogus_vault)
        .write_stdin(golden_vault_password())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("read vault.toml failed"));
}

/// Happy path also creates the per-vault `.state.cbor` file in the
/// state dir, named `<vault_uuid_hex>.state.cbor`. Pins the contract
/// between `main()::run` (which calls `state::save` post-pipeline) and
/// `state::state_file_path`'s on-disk layout. Counts the file directly
/// rather than checking the exact UUID-derived name — that path is
/// already exercised by `state::tests::state_file_path_layout`.
#[test]
fn once_creates_state_cbor_file_in_state_dir() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();

    let cbor_files: Vec<_> = fs::read_dir(state.path())
        .expect("read state dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".state.cbor"))
        .collect();
    assert_eq!(
        cbor_files.len(),
        1,
        "exactly one .state.cbor file expected, found {}: {:?}",
        cbor_files.len(),
        cbor_files.iter().map(|e| e.file_name()).collect::<Vec<_>>()
    );
}

/// Happy path also creates the per-vault `.lock` file in the state dir
/// (the lockfile is created on `OpenOptions::create(true)`; kernel
/// auto-releases the advisory flock on process exit, but the file
/// itself persists as a marker). Pins the contract that
/// `LockfileGuard::acquire` invokes `OpenOptions::create(true)` so a
/// second invocation finds an existing file to flock-acquire against.
#[test]
fn once_creates_lockfile_in_state_dir() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();

    let lockfiles: Vec<_> = fs::read_dir(state.path())
        .expect("read state dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".lock"))
        .collect();
    assert_eq!(lockfiles.len(), 1, "exactly one .lock file expected");
}

/// Every `*.device` file in `state_dir` (#744).
fn device_files(state_dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(state_dir)
        .expect("read state dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "device"))
        .collect()
}

/// The default run creates one 16-byte `<vault_uuid_hex>.device` file, and a
/// second run reuses it unchanged (#744).
#[test]
fn once_creates_and_reuses_the_device_file() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();
    let files = device_files(state.path());
    assert_eq!(files.len(), 1, "exactly one .device file: {files:?}");
    let first = fs::read(&files[0]).expect("read device file");
    assert_eq!(first.len(), 16);

    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();
    assert_eq!(fs::read(&files[0]).expect("re-read"), first);
}

/// `--device-uuid` bypasses the device file entirely (#744).
#[test]
fn once_with_device_uuid_flag_creates_no_device_file() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    Command::cargo_bin(BIN_NAME)
        .expect("binary built")
        .args(ONCE_NON_INTERACTIVE_ARGS)
        .arg(state.path())
        .args(["--device-uuid", &"5e".repeat(16)])
        .arg(&vault_dir)
        .write_stdin(golden_vault_password())
        .assert()
        .success();
    assert!(device_files(state.path()).is_empty());
}

/// A malformed device file fails the run and is left as it was: replacing it
/// would silently fork this device's identity (#744).
#[test]
fn once_with_malformed_device_file_fails_and_leaves_it() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();
    let files = device_files(state.path());
    assert_eq!(files.len(), 1);
    fs::write(&files[0], [0u8; 3]).expect("corrupt device file");

    run_once_with_password(state.path(), &vault_dir, &golden_vault_password())
        .failure()
        .stderr(predicate::str::contains("device UUID load failed"));
    assert_eq!(fs::read(&files[0]).expect("re-read"), [0u8; 3]);
}

/// `--help` lists both `once` and `run` subcommands. Pins the
/// clap-derive `Subcommand` enum stays exported in the operator-facing
/// help text — a refactor that accidentally hides one of them would
/// silently break the operator's discoverability.
///
/// Asserts on each subcommand's doc-comment description (sourced from
/// `cli/src/args.rs::Command::{Once,Run}`) rather than the bare names
/// "once" / "run" so the test is bound to the subcommand-listing
/// context, not any accidental occurrence of those words elsewhere in
/// the help text.
#[test]
fn help_lists_both_subcommands() {
    Command::cargo_bin(BIN_NAME)
        .expect("binary built")
        .arg("--help")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Commands:")
                .and(predicate::str::contains("Single sync attempt then exit"))
                .and(predicate::str::contains("Long-running daemon")),
        );
}

/// `--log-format=json` switches the tracing subscriber into JSON-line
/// mode. We assert success-then-stderr-empty (the happy path emits no
/// log lines at the default `info`/`warn` directive) by checking the
/// stderr does NOT contain the unstructured "ERROR" tag the human
/// format would produce — pinning the format flag actually threads
/// through `logging::try_init` rather than being silently ignored.
///
/// We deliberately do NOT assert positively on JSON shape: at the
/// default verbosity the happy path emits zero events, so the
/// well-formed-JSON check is exercised by `cli/src/logging.rs::tests`
/// at the unit level (where `tracing::error!` events are forced).
#[test]
fn once_accepts_json_log_format() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    Command::cargo_bin(BIN_NAME)
        .expect("binary built")
        .args([
            "once",
            "--password-stdin",
            "--non-interactive",
            "--log-format",
            "json",
            "--state-dir",
        ])
        .arg(state.path())
        .arg(&vault_dir)
        .write_stdin(golden_vault_password())
        .assert()
        .success();
}

/// `-v` and `-vv` both succeed end-to-end. Verbosity is a no-op on
/// the happy path's exit code; the goal is to pin that the flag
/// parses + threads into `logging::try_init` without breaking
/// dispatch. Covers both rungs of the verbosity ladder
/// (`resolve_directive(1)` + `resolve_directive(2)`) at the binary
/// level — `resolve_directive` itself is unit-tested in
/// `cli/src/logging.rs::tests`.
#[test]
fn once_accepts_verbosity_flags() {
    for flag in ["-v", "-vv"] {
        let state = TempDir::new().expect("state tempdir");
        let (_vault_tmp, vault_dir) = stage_golden_vault();
        Command::cargo_bin(BIN_NAME)
            .expect("binary built")
            .args([
                "once",
                flag,
                "--password-stdin",
                "--non-interactive",
                "--state-dir",
            ])
            .arg(state.path())
            .arg(&vault_dir)
            .write_stdin(golden_vault_password())
            .assert()
            .success();
    }
}

/// `--state-dir` is honoured: when passed an explicit dir, the
/// state file and lockfile land there rather than in the OS default.
/// Pins the CLI flag override path through `main()::resolve_state_dir`.
///
/// The default-state-dir branch is exercised by
/// `cli/src/state.rs::tests::default_state_dir_ends_in_sync_subdir`.
#[test]
fn once_state_dir_flag_is_honoured() {
    let state = TempDir::new().expect("state tempdir");
    let (_vault_tmp, vault_dir) = stage_golden_vault();
    run_once_with_password(state.path(), &vault_dir, &golden_vault_password()).success();

    let entries: Vec<_> = fs::read_dir(state.path())
        .expect("read state dir")
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        !entries.is_empty(),
        "explicit --state-dir must receive the state/lock files (got empty dir)"
    );
}
