//! Keeps the desktop integration bins off the developer's real sync state
//! (#978, the desktop twin of the bridge's #931 helper).
//!
//! A bin cannot see the bridge's `cfg(test)` temp default (#735), so without
//! this every open runs the §10 check against
//! `secretary_cli::state::default_state_dir()`, and a machine holding a
//! baseline for golden_vault_001's vault_uuid fails the opens as a rollback.
//! Every open needs a session, so build sessions with [`new_session`]; call
//! [`isolate_sync_state`] before any bridge call made without one.
//!
//! Declare the module ONCE per bin: a second copy would pick a second temp dir,
//! and its first set would panic.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use secretary_desktop::session::VaultSession;

/// Fix this process's sync-state dir to one private temp dir and return it.
/// Idempotent. `keep()` because only the path is stored; one empty dir is left
/// per bin.
pub fn isolate_sync_state() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        tempfile::Builder::new()
            .prefix("secretary-desktop-itest-state-")
            .tempdir()
            .expect("create the integration tests' sync-state dir")
            .keep()
    });
    secretary_ffi_bridge::set_platform_state_dir(dir)
        .expect("a bridge call resolved the real state dir first; build sessions with new_session");
    dir
}

/// [`VaultSession::new`], after [`isolate_sync_state`].
pub fn new_session(device_dir: PathBuf) -> VaultSession {
    isolate_sync_state();
    VaultSession::new(device_dir)
}
