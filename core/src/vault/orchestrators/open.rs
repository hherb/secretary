//! The unlock and open path: [`Unlocker`], [`OpenVault`], [`open_vault`], and
//! the read-only manifest readers built on the same verification.

use std::path::Path;

use crate::crypto::secret::{SecretBytes, Sensitive};
use crate::identity::card::ContactCard;
use crate::unlock::{self, bundle::IdentityBundle, UnlockedIdentity};

use super::*;
use crate::vault::session_state::verify_vault_state_with_toml;
use crate::vault::{Manifest, ManifestFile, VaultError, VectorClockEntry};

/// Caller's choice of unlock path for [`open_vault`].
///
/// The two variants mirror the two §3 / §4 unlock entry points in the
/// `unlock` module. `Password` is the day-to-day path; `Recovery` is
/// the lost-password path that derives the same Identity Block Key
/// from the 24-word BIP-39 mnemonic returned by [`create_vault`].
///
/// The variants borrow rather than own — `open_vault` is a one-shot
/// call and the caller already holds the secrets (a `SecretBytes`
/// password or a stack-allocated `String` mnemonic). Avoiding moves
/// lets the caller keep the values for retry or logging without
/// cloning.
pub enum Unlocker<'a> {
    /// User-supplied master password. Routes through
    /// [`unlock::open_with_password`].
    Password(&'a SecretBytes),
    /// 24-word BIP-39 recovery mnemonic. Routes through
    /// [`unlock::open_with_recovery`]. The string is whitespace-
    /// tolerant — [`unlock::mnemonic::parse`] splits on ASCII
    /// whitespace.
    Recovery(&'a str),
    /// Per-device wrap secret (ADR 0009 / §5a). Recovers the IBK from
    /// `devices/<device_uuid>.wrap` via `unlock::device::open_with_device_secret`.
    /// `device_uuid` locates the wrap file AND is the §3a structural check
    /// (header device_uuid must equal it). The 32-byte secret is what B.3's
    /// Secure Enclave releases after a biometric check.
    DeviceSecret {
        /// 16-byte device UUID — the `devices/<uuid>.wrap` filename + §3a header check.
        device_uuid: &'a [u8; 16],
        /// 32-byte device secret (high-entropy random; not password-derived).
        secret: &'a SecretBytes,
    },
}

/// Live, in-memory state after a successful [`open_vault`].
///
/// The handle owns the Identity Block Key (sensitive; zeroized on
/// drop), the [`IdentityBundle`] (carries owner-side secret keys —
/// also zeroized on drop), the verified owner [`ContactCard`], the
/// decrypted [`Manifest`] body, and the on-disk
/// [`ManifestFile`] envelope. The latter two are kept so that
/// `save_block` (Task 12) and `share_block` (Task 13) can extend the
/// existing manifest without re-reading the file.
///
/// `open_vault` is a plain handle — no I/O is hidden behind it. Once
/// returned, the caller has everything needed to either inspect the
/// manifest or hand the handle to the next orchestrator.
pub struct OpenVault {
    /// 32-byte Identity Block Key. Same `Sensitive<[u8; 32]>` type
    /// that [`unlock::UnlockedIdentity`] returns; dropping the
    /// `OpenVault` zeroizes the wrapped bytes.
    pub identity_block_key: Sensitive<[u8; 32]>,
    /// Owner-side identity bundle (carries the four secret keys).
    pub identity: IdentityBundle,
    /// Owner's self-signed contact card, loaded from
    /// `contacts/<owner_uuid>.card` and self-verified before use.
    pub owner_card: ContactCard,
    /// Decrypted manifest body (§4.2).
    pub manifest: Manifest,
    /// On-disk manifest envelope (§4.1) — header, AEAD nonce, AEAD
    /// ct/tag, author fingerprint, and the §8 hybrid signature. Kept
    /// so subsequent orchestrators can re-sign on update.
    pub manifest_file: ManifestFile,
}

/// Redacted Debug for [`OpenVault`] — mirrors the no-leak-via-Debug
/// policy used by [`unlock::UnlockedIdentity`]. The IBK is the
/// symmetric root secret; the [`IdentityBundle`] carries the four
/// secret keys (its own Debug already redacts). `owner_card`,
/// `manifest`, and `manifest_file` are public material and printed
/// normally.
impl std::fmt::Debug for OpenVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVault")
            .field("identity_block_key", &"<redacted>")
            .field("identity", &self.identity)
            .field("owner_card", &self.owner_card)
            .field("manifest", &self.manifest)
            .field("manifest_file", &self.manifest_file)
            .finish()
    }
}

/// Read `vault.toml` + `identity.bundle.enc` and unlock via the given
/// [`Unlocker`] arm. Shared by [`open_vault`] and
/// [`crate::vault::repair_vault`] so the repair path is never a weaker
/// open (same credential surface, same typed errors).
pub(crate) fn unlock_vault_identity(
    folder: &Path,
    unlocker: Unlocker<'_>,
) -> Result<(Vec<u8>, UnlockedIdentity), VaultError> {
    // Step 1: read vault.toml + identity.bundle.enc
    let vault_toml_path = folder.join(VAULT_TOML_FILENAME);
    let identity_bundle_path = folder.join(IDENTITY_BUNDLE_FILENAME);
    let vault_toml_bytes = std::fs::read(&vault_toml_path).map_err(|e| VaultError::Io {
        context: "failed to read vault.toml",
        source: e,
    })?;
    let identity_bundle_bytes =
        std::fs::read(&identity_bundle_path).map_err(|e| VaultError::Io {
            context: "failed to read identity.bundle.enc",
            source: e,
        })?;

    // Step 2: unlock the identity bundle. Either path produces an
    // UnlockedIdentity carrying the IBK (Sensitive<[u8;32]>) and the
    // owner-side IdentityBundle. Errors propagate via VaultError::Unlock.
    let unlocked = match unlocker {
        Unlocker::Password(p) => {
            unlock::open_with_password(&vault_toml_bytes, &identity_bundle_bytes, p)?
        }
        Unlocker::Recovery(words) => {
            unlock::open_with_recovery(&vault_toml_bytes, &identity_bundle_bytes, words)?
        }
        Unlocker::DeviceSecret {
            device_uuid,
            secret,
        } => {
            let wrap_bytes =
                crate::vault::device_slot::read_device_wrap_bytes(folder, device_uuid)?;
            unlock::device::open_with_device_secret(
                &vault_toml_bytes,
                &wrap_bytes,
                &identity_bundle_bytes,
                device_uuid,
                secret,
            )?
        }
    };

    Ok((vault_toml_bytes, unlocked))
}

/// Open an existing vault at `folder`.
///
/// Sequence (mirrors `docs/vault-format.md` §1 read order):
/// 1. Read `vault.toml` and `identity.bundle.enc` from `folder`.
/// 2. Unlock via `unlocker` — either [`unlock::open_with_password`]
///    or [`unlock::open_with_recovery`]. Both surface as
///    [`VaultError::Unlock`] on failure.
/// 3. Read `manifest.cbor.enc`.
/// 4. Decode the §4.1 envelope via
///    [`crate::vault::manifest::decode_manifest_file`].
/// 5. Load the owner contact card from
///    `contacts/<owner_uuid_hyphenated>.card` (lowercase 8-4-4-4-12
///    hex; matches [`create_vault`]'s output). Self-verify the card
///    via [`ContactCard::verify_self`] — defence-in-depth, since the
///    card is a self-signed structure and its embedded public keys
///    drive step 6.
/// 6. **Verify before decrypt.** Verify the §8 hybrid signature on
///    the manifest envelope using the owner card's `ed25519_pk` and
///    `ml_dsa_65_pk`. Catches a tampered ciphertext / tag / header
///    *before* we reveal anything to the AEAD primitive.
/// 7. AEAD-decrypt the manifest body via
///    [`crate::vault::manifest::decrypt_manifest_body`] using the
///    unlocked Identity Block Key.
/// 8. If `local_highest_clock` is `Some`, run
///    [`crate::vault::manifest::is_rollback`] against the decrypted
///    manifest's `vector_clock`. Returns
///    [`VaultError::Rollback`] when the incoming clock is strictly
///    dominated. Pass `None` to skip the check (e.g. on a fresh
///    install where no highest-seen clock exists yet — the OS-keystore
///    layer is responsible for tracking it; out of scope for this
///    function).
///
/// Sanity checks:
/// - The owner card's `contact_uuid` must equal
///   `identity.user_uuid`. Mismatch → [`VaultError::OwnerUuidMismatch`].
/// - The manifest envelope's `author_fingerprint` must equal the
///   fingerprint of the loaded owner card. Mismatch →
///   [`VaultError::ManifestAuthorMismatch`].
/// - The decrypted manifest's `owner_user_uuid` must equal
///   `identity.user_uuid`. Mismatch → [`VaultError::OwnerUuidMismatch`].
///
/// On success, returns an [`OpenVault`] handle. The handle owns
/// sensitive material; drop it once the caller is done so the
/// zeroizing destructors run.
pub fn open_vault(
    folder: &Path,
    unlocker: Unlocker<'_>,
    local_highest_clock: Option<&[VectorClockEntry]>,
) -> Result<OpenVault, VaultError> {
    // Steps 1-2: read vault.toml + identity.bundle.enc and unlock.
    let (vault_toml_bytes, unlocked) = unlock_vault_identity(folder, unlocker)?;

    // Steps 3-8 + block fingerprints + trash sweeps: shared with the merge
    // commit and the session refresh (#101). The identity moves into
    // `OpenVault` below; only public material comes back.
    let state = verify_vault_state_with_toml(
        folder,
        &vault_toml_bytes,
        &unlocked,
        local_highest_clock,
        None,
    )?;

    Ok(OpenVault {
        identity_block_key: unlocked.identity_block_key,
        identity: unlocked.identity,
        owner_card: state.owner_card,
        manifest: state.manifest,
        manifest_file: state.manifest_file,
    })
}

/// Read, verify, and decrypt the vault manifest using a caller-held
/// `UnlockedIdentity`. Returns just the decrypted [`Manifest`] body —
/// the caller retains ownership of the identity (no `IdentityBundle`
/// clone is performed, consistent with the bundle's no-Clone safety
/// policy).
///
/// The entry point used by [`core::sync::sync_once`] so a sync poll
/// runs in milliseconds (file read + signature verify + AEAD decrypt)
/// rather than seconds (Argon2id derivation + bundle unwrap).
///
/// Performs the same verify-then-decrypt + cross-checks as
/// [`open_vault`] — owner card sanity, manifest signature verify, AEAD
/// decrypt, body↔envelope vault_uuid match, KDF params match, optional
/// §10 rollback check.
///
/// [`core::sync::sync_once`]: crate::sync::sync_once
pub fn read_vault_manifest(
    folder: &Path,
    identity: &UnlockedIdentity,
    local_highest_clock: Option<&[VectorClockEntry]>,
) -> Result<Manifest, VaultError> {
    let vault_toml_path = folder.join(VAULT_TOML_FILENAME);
    let vault_toml_bytes = std::fs::read(&vault_toml_path).map_err(|e| VaultError::Io {
        context: "failed to read vault.toml",
        source: e,
    })?;
    let (_owner_card, manifest_body, _manifest_file, _manifest_envelope_bytes) =
        read_and_verify_manifest(folder, &vault_toml_bytes, identity, local_highest_clock)?;
    Ok(manifest_body)
}

/// Like [`read_vault_manifest`] but returns the verified owner contact
/// card AND the raw manifest envelope bytes alongside the decrypted
/// manifest body.
///
/// `pub(crate)` because the C.1.1a Concurrent dispatch path
/// ([`crate::sync::sync_once`]) needs the owner card (for owner
/// fingerprint + Ed25519/ML-DSA-65 public keys to authenticate
/// conflict-copies) AND the envelope bytes (for the BLAKE3
/// [`crate::sync::ManifestHash`] freshness anchor consumed by
/// C.1.1b's commit path). Returning both from one call closes the
/// previous double-read TOCTOU window where a concurrent writer could
/// rewrite `manifest.cbor.enc` between the verify-decrypt read and a
/// follow-up hash read (issue #80). Doing this from outside the
/// orchestrators module would require duplicating the load + self-
/// verify + AEAD-decrypt + cross-checks already performed once by
/// `read_and_verify_manifest`.
///
/// The returned bytes are the on-disk envelope as read — no
/// canonicalisation — so callers can BLAKE3 them directly to obtain
/// the same value the verifier saw.
pub(crate) fn read_vault_manifest_full(
    folder: &Path,
    identity: &UnlockedIdentity,
    local_highest_clock: Option<&[VectorClockEntry]>,
) -> Result<(ContactCard, Manifest, Vec<u8>), VaultError> {
    let vault_toml_path = folder.join(VAULT_TOML_FILENAME);
    let vault_toml_bytes = std::fs::read(&vault_toml_path).map_err(|e| VaultError::Io {
        context: "failed to read vault.toml",
        source: e,
    })?;
    let (owner_card, manifest, _envelope, manifest_envelope_bytes) =
        read_and_verify_manifest(folder, &vault_toml_bytes, identity, local_highest_clock)?;
    Ok((owner_card, manifest, manifest_envelope_bytes))
}
