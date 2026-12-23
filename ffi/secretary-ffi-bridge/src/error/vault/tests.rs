//! Behavior-pinning tests for [`super::FfiVaultError`] and its
//! `From<secretary_core::vault::VaultError>` mapping.
//!
//! These tests are tightly coupled to the enum variants and their routing
//! decisions — most exist as *tripwires* that turn silent semantic drift
//! into a compile- or assertion-time failure. Test density is intrinsic
//! to the typed-error discipline; they live in a sibling file (per Issue
//! #44) only to keep the parent module under the 500-LOC threshold. The
//! block / share / trash / restore / repair surface (B.4b onwards) lives in
//! the sibling `block_tests` module (#729), for the same reason.

use super::*;
use crate::error::detail;
use secretary_core::unlock::UnlockError;
use secretary_core::vault::VaultError;

#[test]
fn vault_error_folder_invalid_display_uses_dedicated_text() {
    let ffi = FfiVaultError::FolderInvalid {
        detail: detail::literal("fnord"),
    };
    let rendered = format!("{ffi}");
    assert!(
        rendered.contains("vault folder is not accessible"),
        "Display did not contain the dedicated FolderInvalid text: {rendered}",
    );
    assert!(rendered.contains("fnord"), "Display did not include detail");
}

#[test]
fn vault_error_save_crypto_failure_display_uses_dedicated_text() {
    let ffi = FfiVaultError::SaveCryptoFailure {
        detail: detail::literal("encrypt_block aborted: pq sig generation failed"),
    };
    let rendered = format!("{ffi}");
    assert!(
        rendered.contains("save-time crypto failure"),
        "Display did not contain the dedicated SaveCryptoFailure text: {rendered}",
    );
    assert!(
        rendered.contains("encrypt_block aborted"),
        "Display did not include detail: {rendered}",
    );
}

#[test]
fn from_core_vault_error_unlock_arm_delegates_through_ffi_unlock_error() {
    // VaultError::Unlock(WrongPasswordOrCorrupt) → FfiVaultError::WrongPasswordOrCorrupt
    // via the FfiUnlockError translation. Test the full delegation path.
    let core_err = VaultError::Unlock(UnlockError::WrongPasswordOrCorrupt);
    let ffi: FfiVaultError = core_err.into();
    assert!(matches!(ffi, FfiVaultError::WrongPasswordOrCorrupt));
}

#[test]
fn from_core_vault_error_io_not_found_maps_to_folder_invalid() {
    let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "no such file");
    let core_err = VaultError::Io {
        context: "failed to read vault.toml",
        source: io_err,
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::FolderInvalid { detail } = ffi else {
        panic!("expected FolderInvalid, got {ffi:?}");
    };
    assert!(
        detail.as_str().contains("vault.toml") && detail.as_str().contains("no such file"),
        "FolderInvalid detail did not carry context + source: {detail}",
    );
}

#[test]
fn io_already_exists_maps_to_vault_folder_not_empty() {
    // ensure_empty_directory surfaces a non-empty target as
    // Io { ErrorKind::AlreadyExists }; it must route to the dedicated
    // typed variant, NOT fold to CorruptVault.
    let core_err = VaultError::Io {
        context: "vault folder is not empty",
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "expected an empty directory",
        ),
    };
    let ffi = FfiVaultError::from(core_err);
    assert!(
        matches!(ffi, FfiVaultError::VaultFolderNotEmpty),
        "Io{{AlreadyExists}} must map to VaultFolderNotEmpty, got {ffi:?}",
    );
}

#[test]
fn from_core_vault_error_io_permission_denied_maps_to_folder_invalid() {
    let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
    let core_err = VaultError::Io {
        context: "failed to read identity.bundle.enc",
        source: io_err,
    };
    let ffi: FfiVaultError = core_err.into();
    assert!(matches!(ffi, FfiVaultError::FolderInvalid { .. }));
}

#[test]
fn from_core_vault_error_io_not_a_directory_maps_to_folder_invalid() {
    // ensure_empty_directory rejects a path that resolves to a file (not a
    // directory) with Io { ErrorKind::NotADirectory }. That's a wrong-path
    // mistake the caller can fix (pick a folder), so it must surface as the
    // actionable FolderInvalid — NOT fold to the misleading CorruptVault.
    let core_err = VaultError::Io {
        context: "vault folder path is not a directory",
        source: std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "expected an empty directory",
        ),
    };
    let ffi: FfiVaultError = core_err.into();
    assert!(
        matches!(ffi, FfiVaultError::FolderInvalid { .. }),
        "Io{{NotADirectory}} must map to FolderInvalid, got {ffi:?}",
    );
}

#[test]
fn from_core_vault_error_io_other_kind_falls_through_to_corrupt_vault() {
    // Kinds other than NotFound / PermissionDenied / NotADirectory are not
    // foreign-caller-actionable as "your path is wrong" — fold to CorruptVault.
    let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, "bad data");
    let core_err = VaultError::Io {
        context: "failed to parse manifest.cbor.enc",
        source: io_err,
    };
    let ffi: FfiVaultError = core_err.into();
    assert!(matches!(ffi, FfiVaultError::CorruptVault { .. }));
}

#[test]
fn from_core_vault_error_owner_uuid_mismatch_maps_to_corrupt_vault() {
    // Post-unlock integrity failure folds into CorruptVault catchall.
    let core_err = VaultError::OwnerUuidMismatch {
        vault: [0u8; 16],
        found: [1u8; 16],
    };
    let ffi: FfiVaultError = core_err.into();
    assert!(matches!(ffi, FfiVaultError::CorruptVault { .. }));
}

#[test]
fn from_core_vault_error_kdf_params_mismatch_maps_to_corrupt_vault() {
    // Post-unlock integrity failure pinned to CorruptVault.
    // Note: the variant in core is `KdfParamsMismatch` (not `ManifestKdfParamsMismatch`).
    let core_err = VaultError::KdfParamsMismatch;
    let ffi: FfiVaultError = core_err.into();
    assert!(matches!(ffi, FfiVaultError::CorruptVault { .. }));
}

#[test]
fn device_slot_not_found_promotes_to_dedicated_variant() {
    // ADR 0009 (B.2): DeviceSlotNotFound is now a first-class FfiVaultError
    // variant (was folded to CorruptVault in B.1 before the device-slot FFI
    // surface existed). The B.1 CorruptVault fold is intentionally inverted here.
    let core = VaultError::DeviceSlotNotFound;
    let ffi: FfiVaultError = core.into();
    assert!(
        matches!(ffi, FfiVaultError::DeviceSlotNotFound),
        "got {ffi:?}"
    );
}

#[test]
fn unlock_wrong_device_secret_promotes_on_vault_error() {
    let core = VaultError::Unlock(UnlockError::WrongDeviceSecretOrCorrupt);
    let ffi: FfiVaultError = core.into();
    assert!(
        matches!(ffi, FfiVaultError::WrongDeviceSecretOrCorrupt),
        "got {ffi:?}"
    );
}

#[test]
fn unlock_device_uuid_mismatch_promotes_on_vault_error() {
    let core = VaultError::Unlock(UnlockError::DeviceUuidMismatch);
    let ffi: FfiVaultError = core.into();
    assert!(
        matches!(ffi, FfiVaultError::DeviceUuidMismatch { .. }),
        "got {ffi:?}"
    );
}

#[test]
fn unlock_malformed_device_file_folds_to_corrupt_vault() {
    use secretary_core::unlock::device_file::DeviceFileError;
    let core = VaultError::Unlock(UnlockError::MalformedDeviceFile(
        DeviceFileError::BadMagic { got: 0 },
    ));
    let ffi: FfiVaultError = core.into();
    assert!(
        matches!(ffi, FfiVaultError::CorruptVault { .. }),
        "got {ffi:?}"
    );
}

#[test]
fn unlock_malformed_device_secret_folds_to_corrupt_vault_unreachable() {
    // Structurally unreachable through any FFI surface (bridge takes &[u8;32]);
    // the binding raises InvalidArgument first. Pinned like WeakKdfParams.
    let core = VaultError::Unlock(UnlockError::MalformedDeviceSecret { len: 7 });
    let ffi: FfiVaultError = core.into();
    assert!(
        matches!(ffi, FfiVaultError::CorruptVault { .. }),
        "got {ffi:?}"
    );
}

#[test]
fn from_core_vault_error_manifest_author_mismatch_maps_to_corrupt_vault() {
    // Issue #40 explicit-arm pin: post-unlock structural mismatch
    // between manifest header `author_fingerprint` and owner card
    // fingerprint folds to CorruptVault.
    let ffi: FfiVaultError = VaultError::ManifestAuthorMismatch.into();
    assert!(matches!(ffi, FfiVaultError::CorruptVault { .. }));
}

#[test]
fn from_core_vault_error_manifest_vault_uuid_mismatch_maps_to_corrupt_vault() {
    // Issue #40 explicit-arm pin: §4.3 step-5 cross-check failure
    // (manifest header vs body vault_uuid disagreement) folds to
    // CorruptVault.
    let ffi: FfiVaultError = VaultError::ManifestVaultUuidMismatch {
        header: [0u8; 16],
        body: [1u8; 16],
    }
    .into();
    assert!(matches!(ffi, FfiVaultError::CorruptVault { .. }));
}

#[test]
fn from_core_vault_error_clock_overflow_maps_to_corrupt_vault() {
    // Issue #40 explicit-arm pin: vector-clock saturation (a
    // post-unlock structural failure) folds to CorruptVault.
    let ffi: FfiVaultError = VaultError::ClockOverflow {
        device_uuid: [0xee; 16],
    }
    .into();
    assert!(matches!(ffi, FfiVaultError::CorruptVault { .. }));
}

#[test]
fn from_core_vault_error_rollback_maps_to_corrupt_vault() {
    // Issue #40 explicit-arm pin: core's `VaultError::Rollback` still
    // folds to CorruptVault through `From` (refresh, writes, repair; #734).
    // The app-facing open check raises `FfiVaultError::RollbackDetected`
    // directly (#746) and never goes through this conversion.
    let ffi: FfiVaultError = VaultError::Rollback {
        local_clock: vec![],
        incoming_clock: vec![],
    }
    .into();
    assert!(matches!(ffi, FfiVaultError::CorruptVault { .. }));
}
