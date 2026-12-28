//! Inner state of [`super::OpenVaultManifest`] plus the read-only
//! [`BlockSummary`] projection used by the manifest's accessors.

use secretary_core::crypto::secret::Sensitive;
use secretary_core::identity::card::ContactCard;
use secretary_core::vault::{Manifest, ManifestFile};

/// Read-only metadata projection of one [`secretary_core::vault::BlockEntry`].
/// Every field is plaintext in the manifest already, or derived from one that
/// is; no secret material crosses through `BlockSummary`. The struct is `Clone`, `Debug`, and
/// projects directly to a Swift `struct` / Kotlin `data class` /
/// `#[pyclass(frozen)]` at the binding-flavor layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSummary {
    /// 16-byte block UUID identifying the block file on disk.
    pub block_uuid: [u8; 16],
    /// User-visible block name. Plaintext within the encrypted manifest.
    pub block_name: String,
    /// Wall-clock millisecond timestamp at block creation.
    pub created_at_ms: u64,
    /// Wall-clock millisecond timestamp at last modification.
    pub last_modified_ms: u64,
    /// Contact UUIDs of each recipient (always includes owner). Plaintext
    /// within the encrypted manifest. Encoded in ascending lex order.
    pub recipient_uuids: Vec<[u8; 16]>,
    /// True for the block the app keeps its own synced settings in. A client
    /// must not list it as a user block: a record put in it is lost at the next
    /// settings write (#1019). Decided by uuid, not name, so a user block that
    /// carries the reserved name is not flagged.
    pub is_app_settings_block: bool,
}

/// Internal state of [`super::OpenVaultManifest`]. Held inside
/// `Mutex<Option<...>>` so the wrapper can provide idempotent close +
/// non-throwing post-close accessors + thread-safe access. Every field has
/// a production reader: `read_block` takes the manifest, owner card and
/// vault folder, and the write orchestrators (`save_block` and its
/// siblings) take all five through `snapshot_for_save_block`.
///
/// `pub(crate)` so that [`super::OpenVaultManifest::new`] (also
/// `pub(crate)`) can name the type without triggering the
/// `private_interfaces` lint.
pub(crate) struct OpenVaultManifestInner {
    /// 32-byte Identity Block Key. Sensitive; zeroized on drop. Held for
    /// the write orchestrators (B.4c's `save_block` and its siblings),
    /// which use it as the manifest-encryption key.
    /// `read_block` (B.4b) does NOT need the IBK directly — it goes
    /// through `core::block::decrypt_block` with the reader's secret
    /// keys from `UnlockedIdentity`.
    pub(super) identity_block_key: Sensitive<[u8; 32]>,
    /// Decrypted manifest body — block list, vault-level vector clock,
    /// kdf_params attestation, owner UUIDs.
    pub(super) manifest: Manifest,
    /// On-disk manifest envelope (header + AEAD nonce + ct/tag + author
    /// fingerprint + §8 hybrid signature). Held so the write
    /// orchestrators can re-sign on update without re-opening.
    pub(super) manifest_file: ManifestFile,
    /// Owner's self-signed contact card, already self-verified during
    /// `core::open_vault`. B.4b reads it via the bridge-internal
    /// `owner_card()` accessor in `read_block` (sender + reader for the
    /// v1 single-author flow). The write orchestrators hand it to the
    /// temporary `core::OpenVault` they build.
    pub(super) owner_card: ContactCard,
    /// Vault folder path the manifest was opened from. Used by
    /// `read_block` to resolve `blocks/<uuid>.cbor.enc`, and by the
    /// write orchestrators as the folder `core` writes into.
    pub(super) vault_folder: std::path::PathBuf,
}
