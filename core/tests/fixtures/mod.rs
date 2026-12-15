//! Shared test fixtures used by the C.1 sync integration tests.
//! Re-uses the golden_vault_001 inputs JSON sourced by the existing
//! golden_vault_001 integration test.

use std::path::Path;

use secretary_core::crypto::secret::SecretBytes;

/// The `golden_vault_001` fixture password, read by the one canonical
/// reader in `secretary-test-utils` and wrapped in a `SecretBytes` for
/// `open_with_password`.
pub fn golden_vault_001_password() -> SecretBytes {
    SecretBytes::new(secretary_test_utils::golden_vault_001_password())
}

/// Decode the `vault_uuid` from a vault folder's `vault.toml`. Pinned
/// in the golden_vault_001 fixture builder; any drift surfaces here as
/// a decode failure rather than a hard-coded mismatch in callers.
///
/// Shared by the C.1 sync integration tests (`sync.rs`, `sync_ingest.rs`,
/// `sync_ingest_proptest.rs`, `sync_merge.rs`, `sync_merge_vetoes.rs`)
/// which all need the vault's UUID to build a `SyncState` bound to it.
///
/// `#[allow(dead_code)]` because `core/tests/fixtures/mod.rs` is compiled
/// once per `tests/*.rs` test binary; binaries that import the module
/// only for [`golden_vault_001_password`] (e.g. `open_vault.rs`) would
/// see this function as unused.
#[allow(dead_code)]
pub fn extract_vault_uuid(folder: &Path) -> [u8; 16] {
    let s = std::fs::read_to_string(folder.join("vault.toml"))
        .expect("vault.toml must exist in fixture folder");
    let vt = secretary_core::unlock::vault_toml::decode(&s).expect("decode vault.toml");
    vt.vault_uuid
}
