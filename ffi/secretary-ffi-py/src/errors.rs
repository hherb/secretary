//! Python exception classes plus the bridge-error → PyErr translators.
//!
//! Five `FfiUnlockError`-class exceptions and twelve `FfiVaultError`-class
//! exceptions (including the four B.4d `share_block` variants). The
//! translators are free functions rather than `From` impls because the
//! orphan rules forbid `impl From<FfiX> for PyErr` from this downstream
//! crate; the `.map_err(ffi_*_error_to_pyerr)` shape is used at every
//! pyfunction boundary.

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use secretary_ffi_bridge::{FfiUnlockError, FfiVaultError};

create_exception!(secretary_ffi_py, WrongPasswordOrCorrupt, PyException);
create_exception!(secretary_ffi_py, VaultMismatch, PyException);
create_exception!(secretary_ffi_py, CorruptVault, PyException);
create_exception!(secretary_ffi_py, WrongMnemonicOrCorrupt, PyException);
create_exception!(secretary_ffi_py, InvalidMnemonic, PyException);

// FfiVaultError → Python exception classes (B.4a). Five mirror the
// FfiUnlockError exceptions byte-identical on Display string, but they're
// distinct Python classes so foreign callers can `except VaultFolderInvalid:`
// without needing to introspect the exception's source error type.
//
// Naming: prefix with "Vault" to disambiguate from the FfiUnlockError
// classes; the bytes-in callers raise the existing classes, the folder-in
// callers raise these. `VaultMismatchFolder` is renamed from the logical
// `VaultMismatch` to avoid collision with the existing `VaultMismatch`
// class above (which maps to `FfiUnlockError::VaultMismatch`).
create_exception!(secretary_ffi_py, VaultWrongPasswordOrCorrupt, PyException);
create_exception!(secretary_ffi_py, VaultWrongMnemonicOrCorrupt, PyException);
create_exception!(secretary_ffi_py, VaultInvalidMnemonic, PyException);
create_exception!(secretary_ffi_py, VaultMismatchFolder, PyException);
create_exception!(secretary_ffi_py, VaultCorruptVault, PyException);
create_exception!(secretary_ffi_py, VaultFolderInvalid, PyException);
create_exception!(secretary_ffi_py, VaultBlockNotFound, PyException);
create_exception!(secretary_ffi_py, VaultRecordNotFound, PyException);
create_exception!(secretary_ffi_py, VaultSaveCryptoFailure, PyException);
// B.4d share_block error surface — 4 typed exception classes mirroring
// the bridge's FfiVaultError variants.
create_exception!(secretary_ffi_py, VaultNotAuthor, PyException);
create_exception!(secretary_ffi_py, VaultRecipientAlreadyPresent, PyException);
create_exception!(secretary_ffi_py, VaultRecipientNotPresent, PyException);
create_exception!(secretary_ffi_py, VaultCannotRevokeOwner, PyException);
create_exception!(secretary_ffi_py, VaultMissingRecipientCard, PyException);
create_exception!(secretary_ffi_py, VaultCardDecodeFailure, PyException);
// B.5 trash_block / restore_block error surface — 2 typed exception
// classes mirroring the bridge's new FfiVaultError variants.
create_exception!(secretary_ffi_py, VaultBlockUuidAlreadyLive, PyException);
create_exception!(secretary_ffi_py, VaultBlockNotInTrash, PyException);
// #771 / #1016: a write refused because the uuid it would insert is taken.
create_exception!(secretary_ffi_py, VaultBlockUuidInTrash, PyException);
create_exception!(secretary_ffi_py, VaultRecordUuidAlreadyInBlock, PyException);
// #1012: save_block over a block without one of its live records.
create_exception!(secretary_ffi_py, VaultLiveRecordOmitted, PyException);
// #399: restore_block against a purged block — mirrors the
// bridge's FfiVaultError::BlockPurged.
create_exception!(secretary_ffi_py, VaultBlockPurged, PyException);
// D.1.6 share-contacts error surface — 2 typed exception classes mirroring
// the bridge's new FfiVaultError variants.
create_exception!(secretary_ffi_py, VaultContactAlreadyExists, PyException);
create_exception!(secretary_ffi_py, VaultContactNotFound, PyException);
// D.1.7 delete-contact error surface — owner self-card deletion guard.
create_exception!(secretary_ffi_py, VaultCannotDeleteOwnerContact, PyException);
// D.1.13 sync error surface — 5 typed exception classes mirroring the bridge's
// new FfiVaultError sync variants.
create_exception!(secretary_ffi_py, VaultSyncStateVaultMismatch, PyException);
create_exception!(secretary_ffi_py, VaultSyncStateCorrupt, PyException);
create_exception!(secretary_ffi_py, VaultSyncEvidenceStale, PyException);
// A block file the merge must read is unreadable, usually not arrived yet (#781); retryable.
create_exception!(secretary_ffi_py, VaultSyncBlockCopyUnavailable, PyException);
create_exception!(secretary_ffi_py, VaultSyncInProgress, PyException);
create_exception!(secretary_ffi_py, VaultSyncFailed, PyException);
// Interactive conflict-resolution commit path — decisions did not cover the
// recomputed veto set. Mirrors the bridge's FfiVaultError::SyncDecisionsIncomplete.
create_exception!(secretary_ffi_py, VaultSyncDecisionsIncomplete, PyException);
// A manifest write was refused: the vault changed on disk since it was opened.
create_exception!(secretary_ffi_py, VaultChangedOnDisk, PyException);
// An app-facing open was refused as a possible rollback (§10, #746).
create_exception!(secretary_ffi_py, VaultRollbackDetected, PyException);
// ADR 0009 (B.2) device-slot error surface — 3 typed exception classes
// mirroring the bridge's new FfiVaultError device variants.
create_exception!(secretary_ffi_py, VaultDeviceSlotNotFound, PyException);
create_exception!(
    secretary_ffi_py,
    VaultWrongDeviceSecretOrCorrupt,
    PyException
);
create_exception!(secretary_ffi_py, VaultDeviceUuidMismatch, PyException);
// Folder-create precondition — target directory not empty. Mirrors the
// bridge's FfiVaultError::VaultFolderNotEmpty.
create_exception!(secretary_ffi_py, VaultFolderNotEmpty, PyException);
// #374 repair_vault FFI projection — crash-residue "offer Repair" signal
// and the repair-refused outcome. Mirror the bridge's FfiVaultError
// variants; VaultNeedsRepair keeps its bare name (it already reads as
// vault-scoped) while RepairRejected gets the `Vault` prefix like its
// siblings above.
create_exception!(secretary_ffi_py, VaultNeedsRepair, PyException);
create_exception!(secretary_ffi_py, VaultRepairRejected, PyException);

/// Map a bridge-crate `FfiUnlockError` to the matching Python exception
/// class. Used at the `open_with_password` boundary via `.map_err`. A
/// free function (rather than a `From` impl) is preferred because the
/// orphan rules forbid `impl From<FfiUnlockError> for PyErr` from a
/// downstream crate, and `?`-routing isn't needed at the single call
/// site.
pub(crate) fn ffi_unlock_error_to_pyerr(e: FfiUnlockError) -> PyErr {
    match e {
        FfiUnlockError::WrongPasswordOrCorrupt => WrongPasswordOrCorrupt::new_err(e.to_string()),
        FfiUnlockError::WrongMnemonicOrCorrupt => WrongMnemonicOrCorrupt::new_err(e.to_string()),
        FfiUnlockError::InvalidMnemonic { detail } => {
            InvalidMnemonic::new_err(detail.into_string())
        }
        FfiUnlockError::VaultMismatch => VaultMismatch::new_err(e.to_string()),
        FfiUnlockError::CorruptVault { detail } => CorruptVault::new_err(detail.into_string()),
    }
}

/// Map a bridge-crate `FfiVaultError` to the matching Python exception
/// class (B.4a folder-in entry points). Parallels `ffi_unlock_error_to_pyerr`
/// with one-to-one variant translation to the `Vault`-prefixed exception
/// classes. A free function (rather than a `From` impl) mirrors the existing
/// `ffi_unlock_error_to_pyerr` pattern — the orphan rules forbid
/// `impl From<FfiVaultError> for PyErr` here since both types are external.
pub(crate) fn ffi_vault_error_to_pyerr(e: FfiVaultError) -> PyErr {
    match e {
        FfiVaultError::WrongPasswordOrCorrupt => {
            VaultWrongPasswordOrCorrupt::new_err(e.to_string())
        }
        FfiVaultError::WrongMnemonicOrCorrupt => {
            VaultWrongMnemonicOrCorrupt::new_err(e.to_string())
        }
        FfiVaultError::InvalidMnemonic { detail } => {
            VaultInvalidMnemonic::new_err(detail.into_string())
        }
        FfiVaultError::VaultMismatch => VaultMismatchFolder::new_err(e.to_string()),
        FfiVaultError::CorruptVault { detail } => VaultCorruptVault::new_err(detail.into_string()),
        FfiVaultError::FolderInvalid { detail } => {
            VaultFolderInvalid::new_err(detail.into_string())
        }
        FfiVaultError::BlockNotFound { uuid_hex } => {
            // Pass uuid_hex as the exception payload so foreign callers
            // can `except VaultBlockNotFound as e: e.args[0]` to get the
            // hex string back.
            VaultBlockNotFound::new_err(uuid_hex.into_string())
        }
        FfiVaultError::RecordNotFound { uuid_hex } => {
            // Same args[0] contract as VaultBlockNotFound: the record-UUID
            // hex rides as the exception payload.
            VaultRecordNotFound::new_err(uuid_hex.into_string())
        }
        FfiVaultError::SaveCryptoFailure { detail } => {
            VaultSaveCryptoFailure::new_err(detail.into_string())
        }
        // B.4d share_block error surface — same args[0] contract as the
        // existing variants: the exception payload carries the most
        // diagnostic-relevant field so foreign callers can pull it via
        // `except VaultX as e: e.args[0]`.
        FfiVaultError::NotAuthor {
            expected_fingerprint_hex,
            got_fingerprint_hex,
        } => VaultNotAuthor::new_err(crate::detail::fingerprint_mismatch(
            &expected_fingerprint_hex,
            &got_fingerprint_hex,
        )),
        FfiVaultError::RecipientAlreadyPresent => {
            VaultRecipientAlreadyPresent::new_err(e.to_string())
        }
        FfiVaultError::RecipientNotPresent => VaultRecipientNotPresent::new_err(e.to_string()),
        FfiVaultError::CannotRevokeOwner => VaultCannotRevokeOwner::new_err(e.to_string()),
        FfiVaultError::MissingRecipientCard {
            recipient_fingerprint_hex,
        } => VaultMissingRecipientCard::new_err(recipient_fingerprint_hex.into_string()),
        FfiVaultError::CardDecodeFailure { detail } => {
            VaultCardDecodeFailure::new_err(detail.into_string())
        }
        // B.5 trash_block / restore_block error surface.
        FfiVaultError::BlockUuidAlreadyLive { detail } => {
            VaultBlockUuidAlreadyLive::new_err(detail.into_string())
        }
        FfiVaultError::BlockNotInTrash { detail } => {
            VaultBlockNotInTrash::new_err(detail.into_string())
        }
        // #771 / #1016: same args[0] contract, the refused uuid's hex.
        FfiVaultError::BlockUuidInTrash { uuid_hex } => {
            VaultBlockUuidInTrash::new_err(uuid_hex.into_string())
        }
        FfiVaultError::RecordUuidAlreadyInBlock { uuid_hex } => {
            VaultRecordUuidAlreadyInBlock::new_err(uuid_hex.into_string())
        }
        // #1012: args[0] is the omitted record's uuid hex.
        FfiVaultError::LiveRecordOmitted { uuid_hex } => {
            VaultLiveRecordOmitted::new_err(uuid_hex.into_string())
        }
        // #399: same args[0] contract — the purged block's UUID
        // hex rides as the exception payload.
        FfiVaultError::BlockPurged { detail } => VaultBlockPurged::new_err(detail.into_string()),
        // D.1.6 share-contacts error surface — same args[0] contract: the
        // contact-UUID hex rides as the exception payload.
        FfiVaultError::ContactAlreadyExists { uuid_hex } => {
            VaultContactAlreadyExists::new_err(uuid_hex.into_string())
        }
        FfiVaultError::ContactNotFound { uuid_hex } => {
            VaultContactNotFound::new_err(uuid_hex.into_string())
        }
        FfiVaultError::CannotDeleteOwnerContact => VaultCannotDeleteOwnerContact::new_err(
            "the vault owner's own contact card cannot be deleted",
        ),
        FfiVaultError::SyncStateVaultMismatch => {
            VaultSyncStateVaultMismatch::new_err(e.to_string())
        }
        FfiVaultError::SyncStateCorrupt { .. } => VaultSyncStateCorrupt::new_err(e.to_string()),
        FfiVaultError::SyncEvidenceStale => VaultSyncEvidenceStale::new_err(e.to_string()),
        FfiVaultError::SyncBlockCopyUnavailable => {
            VaultSyncBlockCopyUnavailable::new_err(e.to_string())
        }
        FfiVaultError::SyncInProgress => VaultSyncInProgress::new_err(e.to_string()),
        FfiVaultError::SyncFailed { .. } => VaultSyncFailed::new_err(e.to_string()),
        FfiVaultError::VaultChangedOnDisk => VaultChangedOnDisk::new_err(e.to_string()),
        FfiVaultError::RollbackDetected => VaultRollbackDetected::new_err(e.to_string()),
        FfiVaultError::SyncDecisionsIncomplete => {
            VaultSyncDecisionsIncomplete::new_err(e.to_string())
        }
        // ADR 0009 (B.2) device-slot error surface.
        FfiVaultError::DeviceSlotNotFound => VaultDeviceSlotNotFound::new_err(e.to_string()),
        FfiVaultError::WrongDeviceSecretOrCorrupt => {
            VaultWrongDeviceSecretOrCorrupt::new_err(e.to_string())
        }
        FfiVaultError::DeviceUuidMismatch { detail } => {
            VaultDeviceUuidMismatch::new_err(detail.into_string())
        }
        FfiVaultError::VaultFolderNotEmpty => VaultFolderNotEmpty::new_err(e.to_string()),
        FfiVaultError::VaultNeedsRepair { block_uuid_hex } => {
            VaultNeedsRepair::new_err(block_uuid_hex.into_string())
        }
        // Message contract: `VaultRepairRejected`'s single string argument is
        // `"<block_uuid_hex>: <detail>"` — the bridge's two structured fields
        // collapsed into one message per this module's `create_exception!`
        // convention (uniffi/desktop keep them separate). Python callers that
        // need the block UUID split on the first `": "`; `block_uuid_hex` is a
        // hyphenated UUID (no embedded `": "`), so the first split is exact.
        FfiVaultError::RepairRejected {
            block_uuid_hex,
            detail,
        } => VaultRepairRejected::new_err(crate::detail::uuid_prefixed(&block_uuid_hex, &detail)),
    }
}

/// Validate a 16-byte UUID slice; surface wrong length as `ValueError`
/// with the field name embedded in the message. `field` is `&'static str`
/// (rule E5, #486): every live caller names a fixed field, and the one
/// caller that used to need a runtime-computed name
/// (`ApprovedWidening::new`'s `added_recipients[idx]`) now goes through
/// [`indexed_uuid_array_or_value_error`] instead.
pub(crate) fn uuid_array_or_value_error(bytes: &[u8], field: &'static str) -> PyResult<[u8; 16]> {
    bytes.try_into().map_err(|_| {
        pyo3::exceptions::PyValueError::new_err(crate::detail::arg_len(field, 16, bytes.len()))
    })
}

/// [`uuid_array_or_value_error`] for an element of a caller-supplied list,
/// naming the field as `<field>[<index>]` (`ApprovedWidening::new`'s
/// `added_recipients`). `field` stays `&'static str` here too — only the
/// INDEX varies at runtime, and it is an integer this crate already has in
/// hand from the enclosing `enumerate()`, not a runtime string. Before rule
/// E5 (#486) this call site instead built the field name via
/// `&format!("added_recipients[{idx}]")`, exactly the hand-rolled
/// composition E5 exists to confine to `detail.rs`.
pub(crate) fn indexed_uuid_array_or_value_error(
    bytes: &[u8],
    field: &'static str,
    index: usize,
) -> PyResult<[u8; 16]> {
    bytes.try_into().map_err(|_| {
        pyo3::exceptions::PyValueError::new_err(crate::detail::indexed_arg_len(
            field,
            index,
            16,
            bytes.len(),
        ))
    })
}

/// Write-through 32-byte extractor. Mirrors `array32_from_vec_into` in the
/// uniffi crate (`ffi/secretary-ffi-uniffi/src/namespace/mod.rs`): the
/// caller owns the destination slot, so no second `[u8; 32]` is minted on
/// this function's frame for the caller to forget about (#503).
///
/// This replaces a by-value predecessor (`array32_or_value_error`, deleted
/// in the same commit) that materialized its `[u8; 32]` in its OWN frame
/// and returned it. Writing through `out` means the array exists in
/// exactly one place as a SOURCE-LEVEL fact.
///
/// `out` is left UNTOUCHED when `bytes` is the wrong length.
pub(crate) fn array32_into_or_value_error(
    bytes: &[u8],
    out: &mut [u8; 32],
    field: &'static str,
) -> PyResult<()> {
    if bytes.len() != 32 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            crate::detail::arg_len(field, 32, bytes.len()),
        ));
    }
    out.copy_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn array32_into_writes_through_and_rejects_wrong_length() {
        // `PyErr`'s `Display` impl attaches to the Python interpreter
        // (`Python::attach`), which panics with "the Python interpreter is
        // not initialized" unless one exists. `cargo test` on this crate
        // never embeds one (no `auto-initialize` feature; that flag would
        // also leak into `cargo build --release --workspace` outside the
        // dev-dependency edge). `Python::initialize()` is the ungated
        // public API for exactly this: an idempotent, `Once`-guarded
        // `Py_InitializeEx` call requiring no feature flag and no Cargo.toml
        // change.
        pyo3::Python::initialize();

        // `out`'s zero seed does NOT make this assertion vacuous: `src` is
        // `1..=32`, which contains NO zero byte at all, so `assert_eq!`
        // comparing the full arrays catches any partial or missing write —
        // including one that omits exactly index 0 — as a mismatch against
        // `src`, rather than that one byte blending into the zero seed the
        // way it would if `src` started at 0 (as `0..32` does; a regression
        // that wrote every index but 0 would then leave `out[0] == 0 ==
        // src[0]` and pass by coincidence).
        let mut out = [0u8; 32];
        let src: Vec<u8> = (1u8..=32).collect();
        array32_into_or_value_error(&src, &mut out, "device_secret").expect("32 bytes is valid");
        assert_eq!(out.to_vec(), src);

        // A non-zero sentinel: `out2 == [0u8; 32]` would be indistinguishable
        // between "untouched" and "wiped-then-rejected" (the reject path
        // has no wipe to do here, but the assertion below only PROVES the
        // untouched claim because the sentinel isn't the value a wipe would
        // also produce). Mirrors the uniffi sibling test
        // `array32_from_vec_into_writes_through_and_rejects_wrong_length` in
        // `ffi/secretary-ffi-uniffi/src/namespace/mod.rs` (cited by name,
        // not line, so this comment can't drift when that file's lines
        // move — it already has once), which makes the same choice for the
        // same reason.
        let mut out2 = [0xA5u8; 32];
        let short: Vec<u8> = (0u8..31).collect();
        let err = array32_into_or_value_error(&short, &mut out2, "device_secret")
            .expect_err("31 bytes must be rejected");
        // The message must report the ACTUAL wrong length, not 0 — the same
        // "always reports got 0" bug class device.rs's module doc describes:
        // a length read after a manual `.zeroize()` call had already
        // cleared it to 0 (#513).
        assert!(format!("{err}").contains("31"), "got: {err}");
        assert_eq!(
            out2, [0xA5u8; 32],
            "a rejected input must not partially fill"
        );
    }
}
