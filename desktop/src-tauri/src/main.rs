//! Secretary desktop client — Tauri 2 main entry point.
//!
//! D.1.1 walking skeleton. Modules (`auto_lock`, `commands`, `constants`,
//! `dtos`, `errors`, `session`, `settings`, `timer`) live in the sibling
//! library crate ([`secretary_desktop`]) so integration tests in
//! `tests/*.rs` can reach them. Task 4 wired the [`commands`] surface
//! into the Tauri `invoke_handler`; Task 5 adds the auto-lock timer
//! thread, spawned between `Builder::build` and `App::run`. A startup
//! failure up to `App::run` is logged as one structured `error!` line and
//! exits non-zero (#133). Not covered: Tauri creates the config-declared
//! window inside `App::run` (its private setup, at the `Ready` event) and
//! panics if that fails, so a window/webview creation failure still panics.

// Hide the console window on Windows in release builds. Cosmetic for D.1.1
// but the macro is canonical Tauri practice — keep it from day one.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use tauri::{Emitter, Manager};

use secretary_desktop::commands::lock::{
    vault_locked_payload, LOCK_REASON_AUTO, VAULT_LOCKED_EVENT,
};
use secretary_desktop::commands::{
    browse, clipboard, contacts, create, delete, edit, lock, pick, presence, reauth, recent,
    repair, retention, settings, sync, unlock, vault,
};
use secretary_desktop::constants::AUTO_LOCK_TICK_MS;
use secretary_desktop::session::VaultSession;
use secretary_desktop::timer::{poison_should_log, tick, TickOutcome};

/// Whether `url` is an origin the webview is allowed to navigate to.
///
/// The bundled frontend is served from the Tauri custom protocol
/// (`tauri://localhost` on macOS/Linux, `http://tauri.localhost` on
/// Windows). In debug builds the frontend comes from the Vite dev server
/// (`devUrl` in `tauri.conf.json`, `http://localhost:1420`). Everything
/// else — including `https:` to any remote host, `file:`, `data:`,
/// `javascript:` and `blob:` — is refused so plaintext revealed into the
/// webview cannot leave it via a top-level navigation.
fn is_app_origin(url: &tauri::Url) -> bool {
    match url.scheme() {
        "tauri" => true,
        "http" | "https" => {
            let host = url.host_str().unwrap_or("");
            if host == "tauri.localhost" {
                return true;
            }
            // Vite dev server; never reachable in a release build.
            cfg!(debug_assertions) && host == "localhost" && url.port() == Some(1420)
        }
        _ => false,
    }
}

/// The navigation guard as a Tauri plugin: `on_navigation` is consulted for
/// every top-level navigation of every webview and returning `false` cancels
/// it. Registered before any other plugin so it applies to the main window
/// from its first load.
fn navigation_guard_plugin<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("secretary-navigation-guard")
        .on_navigation(|_webview, url| is_app_origin(url))
        .build()
}

/// Why the desktop app could not start. Every variant is fatal: [`main`] logs
/// it as one structured `error!` line and exits non-zero instead of panicking.
#[derive(Debug, thiserror::Error)]
enum StartupError {
    /// `dirs::data_dir()` returned `None`: no persistent per-user data
    /// directory, so the per-vault device-UUID files have nowhere to live.
    #[error("the platform reports no persistent data directory (dirs::data_dir() is None)")]
    NoDataDir,
    /// `Builder::build` failed (runtime/event-loop creation, plugin or
    /// resource init, ...). Window creation is NOT among them: Tauri does
    /// that later, inside `App::run`, where a failure panics.
    #[error("could not build the Tauri application: {0}")]
    Tauri(#[from] tauri::Error),
    /// The OS refused the auto-lock timer thread. Fail closed: the app never
    /// runs without it.
    #[error("could not spawn the auto-lock timer thread: {0}")]
    TimerThread(#[source] std::io::Error),
}

fn main() -> ExitCode {
    // Init `tracing` subscriber for structured logs on stderr. Developer-
    // facing `detail` fields stripped from `AppError` at the IPC seam are
    // still logged at `warn` level here so they're visible to whoever is
    // running the desktop binary from a terminal. The env-filter falls
    // back to "info" if `RUST_LOG` is unset — quiet by default.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    exit_code(start())
}

/// Map the outcome of [`start`] to the process exit code, logging a failure
/// as one structured `error!` line. Split out so a test can drive it under a
/// capturing subscriber.
fn exit_code(outcome: Result<(), StartupError>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "secretary-desktop failed to start");
            ExitCode::FAILURE
        }
    }
}

/// Build the Tauri app, spawn the auto-lock timer and run the event loop.
/// Returns only once the app exits (or failed to start).
fn start() -> Result<(), StartupError> {
    // Resolve the platform-canonical data directory once at startup.
    // `dirs::data_dir()` returns `~/Library/Application Support` on macOS,
    // `~/.local/share` on Linux, `%APPDATA%` on Windows. The per-vault
    // device-UUID files land under `<data_dir>/secretary-desktop/devices/`
    // (see [`secretary_desktop::settings::load_or_create_device_uuid_in`]).
    // Every platform we ship on returns `Some`; a `None` is fatal.
    let device_data_dir = dirs::data_dir().ok_or(StartupError::NoDataDir)?;

    let app = tauri::Builder::default()
        // SECURITY (DT-1): pin webview navigation to the app's own origin.
        // Tauri 2 allows navigation to any URL by default and the CSP's
        // `connect-src`/`form-action` do not govern top-level navigation, so
        // a script running in the (potentially compromised) webview could
        // `reveal_record` everything and then `location.href` the plaintext
        // to an attacker origin — bypassing path binding, the write-only
        // clipboard and every IPC gate. Only the bundled app origin (and the
        // Vite dev server in debug builds) is ever navigable.
        .plugin(navigation_guard_plugin())
        // The dialog plugin is now driven by the Rust backend `pick_*` commands
        // (`commands::pick`, #353) via `DialogExt`. The webview no longer opens
        // dialogs directly; the `dialog:allow-open` capability has been removed.
        .plugin(tauri_plugin_dialog::init())
        // The clipboard-manager plugin exposes the WRITE side of the OS
        // clipboard to the frontend's "copy secret" affordance. The JS
        // companion (`@tauri-apps/plugin-clipboard-manager`) is already
        // installed in `desktop/package.json`. WRITE-ONLY: the capability
        // in `capabilities/default.json` grants only
        // `clipboard-manager:allow-write-text`; no read permission is
        // issued — reading the clipboard is a sensitive capability for a
        // secrets manager.
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(Mutex::new(VaultSession::new(device_data_dir)))
        .invoke_handler(tauri::generate_handler![
            unlock::unlock_with_password,
            unlock::reset_sync_state_and_unlock,
            repair::repair_vault,
            repair::preview_repair,
            vault::list_blocks,
            vault::get_manifest,
            settings::get_settings,
            settings::set_settings,
            lock::lock,
            lock::notify_activity,
            browse::read_block,
            browse::reveal_field,
            clipboard::copy_secret_text,
            clipboard::clear_clipboard,
            create::create_vault,
            create::probe_create_target,
            pick::pick_vault_folder,
            pick::pick_create_folder,
            pick::pick_contact_card,
            pick::pick_export_dir,
            recent::use_recent_vault,
            edit::create_block,
            edit::rename_block,
            edit::save_record,
            edit::save_record_edit,
            edit::reveal_record,
            edit::move_record,
            delete::tombstone_record,
            delete::resurrect_record,
            delete::trash_block,
            delete::restore_block,
            delete::list_trashed_blocks,
            contacts::list_contacts,
            contacts::import_contact,
            contacts::share_block,
            contacts::revoke_block_from,
            contacts::export_contact_card,
            contacts::delete_contact_card,
            contacts::block_recipients,
            contacts::list_contact_blocks,
            sync::sync_status,
            sync::sync_now,
            sync::sync_commit_decisions,
            reauth::verify_password,
            presence::authenticate_presence,
            presence::read_presence_pref,
            presence::write_presence_pref,
            retention::preview_retention,
            retention::run_retention,
            retention::purge_block,
            retention::empty_trash,
        ])
        .build(tauri::generate_context!())?;

    // Spawn the auto-lock timer thread. It lives for the lifetime of the
    // process — the OS reclaims it on exit. No graceful join: the thread
    // sleeps between ticks and the body is pure (no external resource that
    // would leak), so abrupt termination is fine.
    //
    // Spawned here, after `build` and before `run`, rather than in a
    // `Builder::setup` closure: Tauri panics when `setup` returns `Err`
    // ("Failed to setup app"), so a failure there could not be returned.
    // `manage()` registered the session state during `build`, so the thread
    // can already fetch the `Mutex<VaultSession>`; it sleeps a full tick
    // before its first access anyway. `Builder::run` is exactly
    // `build(..)?.run(|_, _| {})`, so nothing else moves.
    let app_handle = app.handle().clone();
    thread::Builder::new()
        .name("secretary-auto-lock-timer".to_string())
        .spawn(move || auto_lock_timer_loop(app_handle))
        .map_err(StartupError::TimerThread)?;

    app.run(|_, _| {});
    Ok(())
}

/// OS thread that drives [`tick`] on a fixed interval. On
/// [`TickOutcome::AutoLocked`] emits the `vault-locked` Tauri event with
/// `{ "reason": "auto" }` so the frontend can render its toast.
///
/// Pulled out as a free function so [`start`] stays terse and the loop body
/// is easy to read top-down.
fn auto_lock_timer_loop(app: tauri::AppHandle) {
    let tick_interval = Duration::from_millis(AUTO_LOCK_TICK_MS);
    // One-shot latch: a poisoned session mutex stays poisoned for the life of
    // the process, so logging on every tick would spam `error!` once per
    // interval forever. Log the first time we observe `Poisoned`, then stay
    // quiet (#147).
    let mut poison_logged = false;
    loop {
        // Sleep *before* the first tick — at startup the session is always
        // locked, so an immediate first tick would be a wasted lock-and-
        // check. The 5 s startup grace also keeps a transiently slow boot
        // from racing the timer against `manage()`'s state registration.
        thread::sleep(tick_interval);

        let state = app.state::<Mutex<VaultSession>>();
        match tick(&state) {
            TickOutcome::AutoLocked => {
                emit_vault_locked(&app, "from auto-lock timer");
            }
            TickOutcome::PoisonedLocked => {
                // The mutex was poisoned while a vault was unlocked; `tick`
                // fail-secure force-locked it this tick. Tell the frontend so it
                // reflects the locked state, and log the underlying fault once.
                // The transition can only happen once (the session is `None`
                // afterwards), so this emit is not part of the anti-spam latch.
                emit_vault_locked(&app, "after poison force-lock");
                if poison_should_log(&mut poison_logged) {
                    tracing::error!(
                        "session mutex poisoned (a prior handler panicked while a vault was \
                         unlocked); vault force-locked, auto-lock timer cannot make progress \
                         until the process restarts"
                    );
                }
            }
            TickOutcome::Poisoned => {
                if poison_should_log(&mut poison_logged) {
                    tracing::error!(
                        "session mutex poisoned (a prior handler panicked while locked); \
                         auto-lock timer cannot make progress until the process restarts"
                    );
                }
            }
            TickOutcome::NoAction | TickOutcome::Skipped => {
                // No-op: either the session is still active, or another
                // command holds the mutex and we'll retry next tick.
            }
        }
    }
}

/// Emit the `vault-locked` Tauri event (`{ "reason": "auto" }`) from the timer
/// thread, logging a single `error!` if the emit fails. The `AutoLocked` and
/// `PoisonedLocked` tick outcomes share this path; `on_failure` names the
/// originating outcome so a failed emit is still attributable in the logs.
fn emit_vault_locked(app: &tauri::AppHandle, on_failure: &str) {
    if let Err(e) = app.emit(VAULT_LOCKED_EVENT, vault_locked_payload(LOCK_REASON_AUTO)) {
        tracing::error!(
            error = %e,
            outcome = on_failure,
            "failed to emit vault-locked event"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};

    /// A `tracing` writer appending into a shared buffer, so a test can read
    /// the line the startup-failure path logged (same shape as the CLI's).
    #[derive(Clone)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("capture buffer poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Run [`exit_code`] under a capturing subscriber; returns the code's
    /// `Debug` form (`ExitCode` has no `PartialEq`) and the log text.
    fn capture(outcome: Result<(), StartupError>) -> (String, String) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(CaptureWriter(buf.clone()))
            .with_ansi(false)
            .without_time()
            .finish();
        let code = tracing::subscriber::with_default(subscriber, || exit_code(outcome));
        let text = String::from_utf8(buf.lock().expect("capture buffer poisoned").clone())
            .expect("log output is valid UTF-8");
        (format!("{code:?}"), text)
    }

    #[test]
    fn a_startup_failure_is_logged_and_exits_non_zero() {
        let (code, logs) = capture(Err(StartupError::NoDataDir));
        assert_eq!(code, format!("{:?}", ExitCode::FAILURE));
        assert_ne!(code, format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(logs.lines().count(), 1, "one structured line: {logs:?}");
        assert!(logs.contains("ERROR"), "{logs:?}");
        assert!(logs.contains("failed to start"), "{logs:?}");
        assert!(
            logs.contains(&StartupError::NoDataDir.to_string()),
            "the line must carry the error text: {logs:?}"
        );
    }

    #[test]
    fn a_source_error_is_carried_into_the_log_line() {
        let source = io::Error::other("thread quota exhausted");
        let (code, logs) = capture(Err(StartupError::TimerThread(source)));
        assert_eq!(code, format!("{:?}", ExitCode::FAILURE));
        assert!(logs.contains("auto-lock timer"), "{logs:?}");
        assert!(logs.contains("thread quota exhausted"), "{logs:?}");
    }

    #[test]
    fn a_clean_run_exits_zero_and_logs_nothing() {
        let (code, logs) = capture(Ok(()));
        assert_eq!(code, format!("{:?}", ExitCode::SUCCESS));
        assert!(logs.is_empty(), "{logs:?}");
    }
}
