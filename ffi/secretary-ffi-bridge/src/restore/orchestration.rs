//! `restore_block` — free-function entry point. Same shape as
//! [`crate::trash::orchestration::trash_block`] but with the richer
//! error mapper: restore can surface the trash-side rejection variants
//! (`BlockUuidAlreadyLive`, `BlockNotInTrash`), the verification-
//! failure variant (`RestoreVerificationFailed` folded to
//! `CorruptVault`), and `MissingRecipientCard` from the contacts/-scan
//! step.
//!
//! Failure invariant: bridge in-memory state is byte-identical to
//! pre-call on Err. On-disk state may have a partial restore (file
//! copied into blocks/ with the trash file kept, manifest still listing
//! the `TrashEntry`) if a crash lands between core's step-6 copy and its
//! step-11 manifest write — recoverable by re-attempting the restore.

use rand_core::OsRng;
use secretary_core::vault::{OpenVault, VaultError};

use crate::error::detail;
use crate::error::FfiVaultError;
use crate::identity::UnlockedIdentity;
use crate::vault::OpenVaultManifest;

/// Restore the most recent trashed copy of a block. See
/// [`secretary_core::vault::restore_block`] for the normative sequence
/// (`docs/vault-format.md` §7.1).
///
/// # Errors
///
/// - [`FfiVaultError::CorruptVault`] — either handle has been wiped,
///   the trashed file failed §6.1 hybrid-signature verification (folded
///   from `RestoreVerificationFailed`), or `replace_manifest_and_file`
///   failed.
/// - [`FfiVaultError::BlockUuidAlreadyLive`] — caller requested
///   restore on a UUID that is currently live; caller must trash the
///   live copy first.
/// - [`FfiVaultError::BlockNotInTrash`] — no matching file in
///   `trash/<uuid>.cbor.enc.*` and no matching `TrashEntry`.
/// - [`FfiVaultError::BlockPurged`] — the `TrashEntry` is marked purged;
///   the ciphertext has been permanently deleted and cannot be restored.
/// - [`FfiVaultError::MissingRecipientCard`] — a recipient on the
///   trashed file's wrap table cannot be resolved to a `contact_uuid`
///   via the contacts/-scan; the trash file and manifest are untouched.
/// - [`FfiVaultError::FolderInvalid`] — I/O failure (e.g. an atomic-write
///   failure copying the block into `blocks/`, or on the manifest).
/// - [`FfiVaultError::SaveCryptoFailure`] — crypto / encoding failure
///   on already-validated inputs.
pub fn restore_block(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    block_uuid: [u8; 16],
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Result<(), FfiVaultError> {
    let (manifest_body, manifest_file, owner_card, ibk, vault_folder) = manifest
        .snapshot_for_save_block()
        .ok_or_else(|| FfiVaultError::CorruptVault {
            detail: detail::literal("vault manifest handle has been closed"),
        })?;
    let identity_clone =
        identity
            .clone_inner_bundle()
            .ok_or_else(|| FfiVaultError::CorruptVault {
                detail: detail::literal("identity handle has been closed"),
            })?;
    let mut open_vault = OpenVault {
        identity_block_key: ibk,
        identity: identity_clone,
        owner_card,
        manifest: manifest_body,
        manifest_file,
    };

    let result = secretary_core::vault::restore_block(
        &vault_folder,
        &mut open_vault,
        block_uuid,
        device_uuid,
        now_ms,
        &mut OsRng,
    );

    match result {
        Ok(()) => manifest
            .replace_manifest_and_file(open_vault.manifest, open_vault.manifest_file)
            .map_err(|e| FfiVaultError::CorruptVault {
                detail: detail::gated(&e),
            }),
        Err(e) => Err(map_core_vault_error_restore(e)),
    }
}

/// Map `core::VaultError` → `FfiVaultError` for the restore path.
///
/// Exhaustive (no `_ =>` catchall) per issue #40. The five restore-
/// specific routings are typed (`BlockUuidAlreadyLive`,
/// `BlockNotInTrash`, `BlockPurged`, `RestoreVerificationFailed`,
/// `MissingRecipientCard`); the rest fold to `SaveCryptoFailure` as
/// the umbrella variant.
pub(crate) fn map_core_vault_error_restore(e: VaultError) -> FfiVaultError {
    match &e {
        // #101: stale-session guard refused before any write.
        VaultError::ManifestChangedOnDisk => FfiVaultError::VaultChangedOnDisk,
        e @ VaultError::Io { .. } => FfiVaultError::FolderInvalid {
            detail: detail::gated(e),
        },
        VaultError::BlockUuidAlreadyLive { block_uuid } => FfiVaultError::BlockUuidAlreadyLive {
            detail: detail::uuid_hex(block_uuid),
        },
        VaultError::BlockNotInTrash { block_uuid } => FfiVaultError::BlockNotInTrash {
            detail: detail::uuid_hex(block_uuid),
        },
        // "Data on disk doesn't match what we signed" — the
        // CorruptVault contract.
        e @ VaultError::RestoreVerificationFailed { .. } => FfiVaultError::CorruptVault {
            detail: detail::gated(e),
        },
        // #205: the file whose suffix equals the signed tombstoned_at_ms is
        // absent (authentic-current trashed file removed/renamed). Same
        // "data on disk doesn't match what we signed" contract as
        // RestoreVerificationFailed → fold to CorruptVault.
        e @ VaultError::RestoreTargetMissing { .. } => FfiVaultError::CorruptVault {
            detail: detail::gated(e),
        },
        // #399: the block's TrashEntry is marked purged. Unlike
        // RestoreVerificationFailed / RestoreTargetMissing this is NOT an
        // integrity failure — it's an expected, intentional state (the
        // ciphertext was deliberately purged, locally or propagated from
        // another device) — so it gets its own typed variant, mirroring
        // `BlockNotInTrash` above, rather than folding to CorruptVault.
        VaultError::BlockPurged { block_uuid } => FfiVaultError::BlockPurged {
            detail: detail::uuid_hex(block_uuid),
        },
        // The contacts/-scan in restore step 5 surfaces this when a
        // wrap's recipient is not in contacts/.
        VaultError::MissingRecipientCard { fingerprint } => FfiVaultError::MissingRecipientCard {
            recipient_fingerprint_hex: detail::fingerprint_hex(fingerprint),
        },
        // The remaining variants either cannot fire from
        // core::restore_block (NotAuthor, RecipientAlreadyPresent,
        // RecipientNotPresent, CannotRevokeOwner — those are
        // share/revoke-only; BlockNotFound — restore doesn't
        // look up a live BlockEntry by UUID) or are crypto / encoding
        // failures on already-validated inputs.
        VaultError::Record(_)
        | VaultError::Block(_)
        | VaultError::Manifest(_)
        | VaultError::Conflict(_)
        | VaultError::Rollback { .. }
        | VaultError::Unlock(_)
        | VaultError::Card(_)
        | VaultError::Sig(_)
        | VaultError::OwnerUuidMismatch { .. }
        | VaultError::ManifestAuthorMismatch
        | VaultError::OwnerCardKeyMismatch
        | VaultError::ManifestVaultUuidMismatch { .. }
        | VaultError::KdfParamsMismatch
        | VaultError::ClockOverflow { .. }
        | VaultError::ContactCardUuidMismatch { .. }
        | VaultError::NotAuthor { .. }
        | VaultError::BlockNotFound { .. }
        | VaultError::RecipientAlreadyPresent
        | VaultError::RecipientNotPresent
        | VaultError::CannotRevokeOwner
        // #771: save_block-only.
        | VaultError::BlockUuidInTrash { .. }
        // Unreachable from restore_block (open_vault always precedes
        // and would have surfaced this earlier), but listed for
        // exhaustiveness per issue #40. The generic `From<VaultError>`
        // impl routes this to `CorruptVault` on the read path.
        | VaultError::BlockFingerprintMismatch { .. }
        // #350: unreachable from restore_block (repair is a separate
        // orchestrator entry point); listed for exhaustiveness per
        // issue #40.
        | VaultError::BlockFileMissing { .. }
        | VaultError::RepairRejected { .. }
        // ADR 0009 (B.1): unreachable from restore_block; listed for
        // exhaustiveness per issue #40.
        | VaultError::DeviceSlotNotFound => FfiVaultError::SaveCryptoFailure {
            detail: detail::gated(&e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_core_block_uuid_already_live_routes_typed() {
        let core_err = VaultError::BlockUuidAlreadyLive {
            block_uuid: [0xaa; 16],
        };
        let ffi = map_core_vault_error_restore(core_err);
        let FfiVaultError::BlockUuidAlreadyLive { detail } = ffi else {
            panic!("expected BlockUuidAlreadyLive");
        };
        assert!(detail.as_str().contains("aa"));
    }

    #[test]
    fn map_core_block_not_in_trash_routes_typed() {
        let core_err = VaultError::BlockNotInTrash {
            block_uuid: [0xbb; 16],
        };
        let ffi = map_core_vault_error_restore(core_err);
        let FfiVaultError::BlockNotInTrash { detail } = ffi else {
            panic!("expected BlockNotInTrash");
        };
        assert!(detail.as_str().contains("bb"));
    }

    #[test]
    fn map_core_block_purged_routes_typed() {
        let core_err = VaultError::BlockPurged {
            block_uuid: [0xff; 16],
        };
        let ffi = map_core_vault_error_restore(core_err);
        let FfiVaultError::BlockPurged { detail } = ffi else {
            panic!("expected BlockPurged, got {ffi:?}");
        };
        assert!(detail.as_str().contains("ff"));
    }

    #[test]
    fn map_core_restore_verification_failed_folds_to_corrupt_vault() {
        let core_err = VaultError::RestoreVerificationFailed {
            block_uuid: [0xcc; 16],
            detail: "sig mismatch".into(),
        };
        let ffi = map_core_vault_error_restore(core_err);
        let FfiVaultError::CorruptVault { detail } = ffi else {
            panic!("expected CorruptVault");
        };
        assert!(detail.as_str().contains("sig mismatch"));
        assert!(detail.as_str().contains("verification"));
        // #480: the fold renders core's own Display, whose `{block_uuid:?}`
        // is a Debug byte array — pin the shape so a drift back to the
        // pre-#480 hand-rolled hex rendering is caught.
        assert!(
            detail.as_str().contains("[204, 204,"),
            "Debug-array uuid rendering missing: {detail}"
        );
        assert!(
            !detail.as_str().contains("cccc"),
            "unexpected hex uuid rendering: {detail}"
        );
    }

    #[test]
    fn map_core_restore_target_missing_folds_to_corrupt_vault() {
        // #205: the file whose suffix equals the signed tombstoned_at_ms is
        // absent. Same CorruptVault fold as RestoreVerificationFailed;
        // asserted on content, not just shape (#475 discipline).
        let core_err = VaultError::RestoreTargetMissing {
            block_uuid: [0x11; 16],
            expected_tombstoned_at_ms: 1_714_060_900_000,
        };
        let ffi = map_core_vault_error_restore(core_err);
        let FfiVaultError::CorruptVault { detail } = ffi else {
            panic!("expected CorruptVault, got {ffi:?}");
        };
        assert!(
            detail.as_str().contains("restore target for block"),
            "context phrase missing: {detail}"
        );
        assert!(
            detail.as_str().contains("[17, 17,"),
            "Debug-array uuid rendering missing: {detail}"
        );
        assert!(
            detail.as_str().contains("1714060900000"),
            "signed tombstoned_at_ms missing: {detail}"
        );
    }

    #[test]
    fn map_core_missing_recipient_card_routes_typed() {
        let core_err = VaultError::MissingRecipientCard {
            fingerprint: [0xdd; 16],
        };
        let ffi = map_core_vault_error_restore(core_err);
        let FfiVaultError::MissingRecipientCard {
            recipient_fingerprint_hex,
        } = ffi
        else {
            panic!("expected MissingRecipientCard");
        };
        assert!(recipient_fingerprint_hex.as_str().contains("dd"));
    }

    #[test]
    fn map_core_block_not_found_folds_to_save_crypto_failure() {
        // BlockNotFound can't fire from core::restore_block (restore
        // looks up TrashEntry, not BlockEntry); routes to the umbrella
        // surface as a programmer-error signal.
        let core_err = VaultError::BlockNotFound {
            block_uuid: [0xee; 16],
        };
        let ffi = map_core_vault_error_restore(core_err);
        assert!(matches!(ffi, FfiVaultError::SaveCryptoFailure { .. }));
    }
}
