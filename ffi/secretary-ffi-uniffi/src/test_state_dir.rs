//! Keeps this crate's lib tests off the developer's real sync state (#931).
//!
//! The bridge's `#[cfg(test)]` temp default (#735) is not active when this
//! crate's tests build the bridge, so a golden-vault open here would run the
//! §10 check against `secretary_cli::state::default_state_dir()`. Tests open
//! through [`open_vault_with_password`] instead of the namespace's.

use std::path::PathBuf;
use std::sync::OnceLock;

use crate::errors::VaultError;
use crate::wrappers::vault::OpenVaultOutput;

/// Fix this process's sync-state dir to one private temp dir, then open.
pub(crate) fn open_vault_with_password(
    folder_path: Vec<u8>,
    password: &[u8],
) -> Result<OpenVaultOutput, VaultError> {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        tempfile::Builder::new()
            .prefix("secretary-uniffi-test-state-")
            .tempdir()
            .expect("create the lib tests' sync-state dir")
            .keep()
    });
    secretary_ffi_bridge::set_platform_state_dir(dir)
        .expect("a bridge call resolved the real state dir first; open through test_state_dir");
    crate::namespace::open_vault_with_password(folder_path, password)
}
