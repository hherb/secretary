//! Master-password and recovery-key unlock paths.
//! See `docs/crypto-design.md` §3 (Master KEK), §4 (Recovery KEK), §5 (Identity Bundle wrap)
//! and `docs/vault-format.md` §2 (vault.toml), §3 (identity.bundle.enc).
//!
//! ## Layout
//!
//! Split by role (#811); every `crate::unlock::*` path is unchanged.
//!
//! - this file: [`UnlockError`], the [`CreatedVault`] and
//!   [`UnlockedIdentity`] outputs with their redacting `Debug`, and the
//!   helpers the create and open paths share (`compose_aad`,
//!   `decrypt_bundle_to_identity`, `vault_toml_not_utf8`).
//! - `create.rs`: [`create_vault`] and [`create_vault_unchecked`].
//! - `open.rs`: [`open_with_password`] and [`open_with_recovery`].
//! - `create_tests.rs`: the create/open round-trip tests.

pub mod bundle;
pub mod bundle_file;
pub mod device;
pub mod device_file;
pub mod mnemonic;
pub mod vault_toml;

mod create;
mod open;

pub use create::{create_vault, create_vault_unchecked};
pub use open::{open_with_password, open_with_recovery};

use core::fmt;

use crate::crypto::aead::decrypt;
use crate::crypto::kdf::{KdfError, TAG_ID_BUNDLE};
use crate::crypto::secret::Sensitive;

#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("wrong password or vault corruption")]
    WrongPasswordOrCorrupt,
    #[error("wrong recovery mnemonic or vault corruption")]
    WrongMnemonicOrCorrupt,
    #[error("wrong device secret or vault corruption")]
    WrongDeviceSecretOrCorrupt,
    #[error("malformed device wrap file: {0}")]
    MalformedDeviceFile(#[from] device_file::DeviceFileError),
    #[error("device secret must be exactly 32 bytes, got {len}")]
    MalformedDeviceSecret { len: usize },
    /// The device wrap file's header `device_uuid` does not equal the
    /// `<device-uuid>` it was looked up by (vault-format §3a). Rejects a
    /// relabeled wrap file within the same vault (`device_uuid` is not in
    /// the AEAD AAD, so this is a structural integrity check).
    #[error("device wrap file device_uuid does not match the requested device")]
    DeviceUuidMismatch,
    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(#[from] mnemonic::MnemonicError),
    #[error("vault data integrity failure")]
    CorruptVault,
    #[error("vault.toml and identity.bundle.enc reference different vaults")]
    VaultMismatch,

    #[error("malformed vault.toml: {0}")]
    MalformedVaultToml(#[from] vault_toml::VaultTomlError),
    #[error("malformed identity.bundle.enc: {0}")]
    MalformedBundleFile(#[from] bundle_file::BundleFileError),
    #[error("malformed identity bundle plaintext: {0}")]
    MalformedBundle(#[from] bundle::BundleError),

    #[error("KDF failure: {0}")]
    KdfFailure(#[from] KdfError),

    /// `kdf_params.memory_kib` is below the §1.2 v1 floor (currently 64 MiB).
    /// Returned by [`create_vault`] to prevent silent production of weak
    /// vaults. Tests that need fast Argon2id can call
    /// [`create_vault_unchecked`] explicitly.
    #[error("Argon2id memory_kib ({memory_kib}) is below v1 floor ({min_memory_kib})")]
    WeakKdfParams {
        memory_kib: u32,
        min_memory_kib: u32,
    },
}

// AEAD failures are mapped at every call site:
//   - decrypt failures → WrongPasswordOrCorrupt / WrongMnemonicOrCorrupt /
//     CorruptVault depending on which payload failed (position-specific).
//   - encrypt failures → infallible for §5 input sizes (max ~5 KB bundle
//     plaintext, exactly 32 B IBK wraps) — handled with .expect rather
//     than ? at the create_vault_unchecked call sites.
//
// There is therefore deliberately NO `From<AeadError> for UnlockError`
// impl. A `?` on an aead call anywhere in `unlock` (the call sites are in
// this file, `create.rs`, `open.rs` and `device.rs`) would be a compile
// error, which is the right outcome — every aead error site is
// position-specific and must be mapped explicitly.

// ---------------------------------------------------------------------------
// Output types: create_vault (CreatedVault) and the open paths (UnlockedIdentity)
// ---------------------------------------------------------------------------

pub struct CreatedVault {
    pub vault_toml_bytes: Vec<u8>,
    pub identity_bundle_bytes: Vec<u8>,
    pub recovery_mnemonic: mnemonic::Mnemonic,
    pub identity_block_key: Sensitive<[u8; 32]>,
    pub identity: bundle::IdentityBundle,
}

pub struct UnlockedIdentity {
    pub identity_block_key: Sensitive<[u8; 32]>,
    pub identity: bundle::IdentityBundle,
}

/// Redacted Debug for CreatedVault — mirrors IdentityBundle / Mnemonic policy.
/// Secret fields are replaced with `<redacted>`; byte-vector lengths and the
/// non-secret display_name are shown so logs remain useful.
impl fmt::Debug for CreatedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedVault")
            .field("vault_toml_bytes_len", &self.vault_toml_bytes.len())
            .field(
                "identity_bundle_bytes_len",
                &self.identity_bundle_bytes.len(),
            )
            .field("recovery_mnemonic", &self.recovery_mnemonic) // delegates to Mnemonic's redacting Debug
            .field("identity_block_key", &"<redacted>")
            .field("identity", &self.identity) // delegates to IdentityBundle's redacting Debug
            .finish()
    }
}

/// Redacted Debug for UnlockedIdentity — same no-leak-via-Debug policy as
/// CreatedVault; the identity_block_key is the symmetric root secret.
impl fmt::Debug for UnlockedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedIdentity")
            .field("identity_block_key", &"<redacted>")
            .field("identity", &self.identity)
            .finish()
    }
}

/// Concatenate a domain-separation tag with a vault UUID to form the AEAD AAD.
pub(crate) fn compose_aad(tag: &[u8], vault_uuid: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len() + vault_uuid.len());
    out.extend_from_slice(tag);
    out.extend_from_slice(vault_uuid);
    out
}

/// Final stage shared by all unlock paths: AEAD-decrypt the identity bundle
/// under the recovered IBK and CBOR-decode it. Any failure post-IBK-recovery
/// is corruption, not user error. Takes ownership of the IBK so the returned
/// `UnlockedIdentity` holds the single live copy.
pub(crate) fn decrypt_bundle_to_identity(
    identity_block_key: Sensitive<[u8; 32]>,
    bundle_nonce: &[u8; bundle_file::NONCE_LEN],
    bundle_ct_with_tag: &[u8],
    vault_uuid: &[u8; 16],
) -> Result<UnlockedIdentity, UnlockError> {
    let bundle_aad = compose_aad(TAG_ID_BUNDLE, vault_uuid);
    let bundle_plaintext = decrypt(
        &identity_block_key,
        bundle_nonce,
        &bundle_aad,
        bundle_ct_with_tag,
    )
    .map_err(|_| UnlockError::CorruptVault)?;
    let identity = bundle::IdentityBundle::from_canonical_cbor(bundle_plaintext.expose())?;
    Ok(UnlockedIdentity {
        identity_block_key,
        identity,
    })
}

/// Construct the layered error returned when vault.toml bytes aren't UTF-8.
/// Used by both open paths; the underlying `MalformedToml` variant is the
/// right inner error since "non-UTF-8 bytes" is a parse failure, not a
/// missing field.
fn vault_toml_not_utf8() -> UnlockError {
    UnlockError::MalformedVaultToml(vault_toml::VaultTomlError::MalformedToml(
        "non-UTF-8 input".to_string(),
    ))
}

#[cfg(test)]
mod create_tests;
