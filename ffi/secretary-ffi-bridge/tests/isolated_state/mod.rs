//! Keeps integration bins off the developer's real sync state (#931).
//!
//! The bridge's lib tests get a temp state dir under `#[cfg(test)]` (#735),
//! but an integration bin cannot see that cfg. Without this module, every open
//! here runs the §10 check against `secretary_cli::state::default_state_dir()`,
//! so a machine holding a baseline for golden_vault_001's vault_uuid fails the
//! opens as a rollback. Import these same-named wrappers in place of the
//! bridge's opens.
//!
//! Declare the module ONCE per bin: a bin that uses `share_block_helpers`
//! reaches it as `share_block_helpers::isolated_state`. A second copy would
//! pick a second temp dir, and its first set would panic.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use secretary_ffi_bridge::{FfiVaultError, OpenVaultOutput};

/// Fix this process's sync-state dir to one private temp dir. Idempotent.
/// `keep()` because only the path is stored; one empty dir is left per bin.
pub fn isolate_sync_state() {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        tempfile::Builder::new()
            .prefix("secretary-bridge-itest-state-")
            .tempdir()
            .expect("create the integration tests' sync-state dir")
            .keep()
    });
    secretary_ffi_bridge::set_platform_state_dir(dir)
        .expect("a bridge call resolved the real state dir first; open through isolated_state");
}

pub fn open_vault_with_password(
    folder: &Path,
    password: &[u8],
) -> Result<OpenVaultOutput, FfiVaultError> {
    isolate_sync_state();
    secretary_ffi_bridge::open_vault_with_password(folder, password)
}

pub fn open_vault_with_recovery(
    folder: &Path,
    mnemonic_bytes: &[u8],
) -> Result<OpenVaultOutput, FfiVaultError> {
    isolate_sync_state();
    secretary_ffi_bridge::open_vault_with_recovery(folder, mnemonic_bytes)
}
