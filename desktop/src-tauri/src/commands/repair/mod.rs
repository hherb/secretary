//! `repair_vault` / `preview_repair` commands (#374).
//!
//! Mirrors `commands/unlock.rs::unlock_with_password` / `_impl`: under the
//! session mutex, the `VaultFolder` approval gate and then a reservation of
//! the unlock slot (so repair, preview and unlock are refused while another
//! holds it); with the mutex released (#852, as #144 did for unlock), the
//! plaintext-path validation and the KDF-bearing bridge call. The one shape
//! difference from `unlock` is that repair needs the per-vault device UUID
//! *before* it can open the vault (the bridge's `repair_vault_with_password`
//! takes `device_uuid` as an input, not an output) — see `repair_vault_core`,
//! which resolves it from `vault.toml` via `read_vault_uuid_from_toml` up
//! front. `preview_repair` needs no device UUID at all (see
//! `preview_repair_core`).
//!
//! A `lock()` landing mid-attempt cancels the ticket. For an unlock or a
//! preview that frees the slot at once (the #144 semantics), but a repair
//! may still be writing the folder, so a cancelled repair keeps the slot
//! reserved until its bridge call returns (#962,
//! [`VaultSession::begin_repair`]): no unlock, repair or preview starts
//! alongside it; each is refused with `AppError::RepairFinishing` (#989).
//! Core's `repair_vault` also re-checks the on-disk manifest before it
//! writes (`ensure_manifest_unchanged_on_disk`).
//!
//! `preview_repair` returns [`crate::dtos::RepairPreviewDto`], letting the
//! frontend show an informed-consent prompt (recipient names + fingerprints)
//! BEFORE the user approves a set of [`ApprovedWideningArg`]s to hand back
//! to `repair_vault`. This module owns the hex↔bytes conversion for that
//! approval set: `parse_hyphenated_uuid` and `parse_plain_hex` decode the
//! wire strings, folding any bad shape to `AppError::InvalidArgument` — per
//! the project convention that FFI input validation lives at the binding
//! wrapper (this command module), not the bridge (`FfiApprovedWidening`'s own
//! doc comment: the bridge trusts its caller for these fixed-size arrays).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use secretary_ffi_bridge::{FfiApprovedWidening, FfiRepairPreview, FfiVaultError, OpenVaultOutput};
use tauri::State;

use crate::auto_lock::now_ms;
use crate::commands::shared::lock_session;
use crate::commands::unlock::{validate_vault_path, UnlockReservation};
use crate::dtos::{ApprovedWideningArg, ManifestDto, RepairPreviewDto};
use crate::errors::AppError;
use crate::path_auth::{MatchMode, PathPurpose};
use crate::secret_arg::Password;
use crate::session::VaultSession;
use crate::settings;

/// Parse a lowercase-hyphenated UUID string (`8-4-4-4-12` hex groups, e.g.
/// `"01234567-89ab-cdef-0123-456789abcdef"`) into 16 bytes. This is the
/// exact format `secretary_core::vault::format_uuid_hyphenated` produces —
/// the shape `preview_repair`'s DTO passes through verbatim as
/// `block_uuid_hex` / `uuid_hex` — so an `ApprovedWideningArg` built from
/// that DTO round-trips through this parser. Wrong length or a missing
/// hyphen folds to `AppError::InvalidArgument` before the hex body is even
/// decoded; bad hex characters in the remaining 32 chars fold there too.
fn parse_hyphenated_uuid(s: &str) -> Result<[u8; 16], AppError> {
    let bytes = s.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return Err(AppError::InvalidArgument {
            detail: format!("not a hyphenated uuid (expected 8-4-4-4-12 hex groups): {s:?}"),
        });
    }
    let hex_only: String = s.chars().filter(|c| *c != '-').collect();
    let decoded = hex::decode(&hex_only).map_err(|e| AppError::InvalidArgument {
        detail: format!("invalid uuid hex {s:?}: {e}"),
    })?;
    decoded
        .try_into()
        .map_err(|v: Vec<u8>| AppError::InvalidArgument {
            detail: format!("uuid {s:?} decoded to {} bytes, expected 16", v.len()),
        })
}

/// Decode a plain (non-hyphenated) hex string into exactly `N` bytes — used
/// for the 64-char BLAKE3-256 `file_fingerprint_hex`. Bad hex or wrong
/// length folds to `AppError::InvalidArgument`.
fn parse_plain_hex<const N: usize>(s: &str) -> Result<[u8; N], AppError> {
    let decoded = hex::decode(s).map_err(|e| AppError::InvalidArgument {
        detail: format!("invalid hex {s:?}: {e}"),
    })?;
    decoded
        .try_into()
        .map_err(|v: Vec<u8>| AppError::InvalidArgument {
            detail: format!("hex {s:?} decoded to {} bytes, expected {N}", v.len()),
        })
}

/// Decode one frontend-supplied `ApprovedWideningArg` into the bridge's
/// `FfiApprovedWidening`. Every hex field is validated here (the bridge
/// trusts its caller for these fixed-size arrays — see the module doc).
fn convert_approval(arg: ApprovedWideningArg) -> Result<FfiApprovedWidening, AppError> {
    let block_uuid = parse_hyphenated_uuid(&arg.block_uuid_hex)?;
    let file_fingerprint = parse_plain_hex::<32>(&arg.file_fingerprint_hex)?;
    let committed_fingerprint = parse_plain_hex::<32>(&arg.committed_fingerprint_hex)?;
    let added_recipients = arg
        .added_uuids_hex
        .iter()
        .map(|s| parse_hyphenated_uuid(s))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(FfiApprovedWidening {
        block_uuid,
        file_fingerprint,
        committed_fingerprint,
        added_recipients,
    })
}

/// Read the `vault_uuid` field out of `<folder>/vault.toml` and decode its
/// canonical hyphenated form to 16 bytes, by delegating to the same
/// `secretary_core::unlock::vault_toml::decode` the open/orchestrator path
/// uses. (The §10 rollback baseline is no longer keyed off this plaintext
/// value: since #384, core `repair_vault` invokes a bridge-supplied
/// baseline provider with the **verified** manifest `vault_uuid` — see
/// `baseline_provider` in
/// `ffi/secretary-ffi-bridge/src/repair/orchestration.rs`.) Reusing
/// `decode` keeps a single
/// canonical-UUID parser — core's private `parse_uuid_canonical` — as the one
/// source of truth for the hyphenated-form rules (length, hyphen positions,
/// lowercase-only hex) instead of maintaining a second desktop-local mirror
/// that could silently drift.
///
/// `decode` validates the *full* `vault.toml` shape (`format_version`,
/// `suite_id`, `[kdf]` with a valid salt, ...), not just `vault_uuid`. That is
/// not a stricter precondition in practice: this fn is only reached from
/// `repair_vault_core`, and repair is only offered after a normal
/// `open_vault` already surfaced `vault_needs_repair` — an open that itself
/// ran `decode` successfully. A `vault.toml` that would fail `decode` here
/// would already have failed the open, so this never rejects a file the old
/// single-field parse would have accepted at a real call site; if anything it
/// fails a tampered file marginally earlier.
pub(crate) fn read_vault_uuid_from_toml(folder: &Path) -> Result<[u8; 16], AppError> {
    let toml_path = folder.join("vault.toml");
    let text = std::fs::read_to_string(&toml_path).map_err(|e| AppError::Io {
        detail: format!("read vault.toml: {e}"),
    })?;
    let decoded =
        secretary_core::unlock::vault_toml::decode(&text).map_err(|e| AppError::VaultCorrupt {
            detail: format!("parse vault.toml: {e}"),
        })?;
    Ok(decoded.vault_uuid)
}

/// Tauri-side entry point. Thin delegating shell; logic lives in
/// [`repair_vault_impl`].
///
/// `password: Password` is the same zeroize-typed IPC boundary `unlock`
/// uses — see `unlock_with_password`'s doc comment. `approvals` (#374)
/// is the frontend's consented recipient-widening set, built from a
/// prior `preview_repair` result; an empty vec preserves the pre-#374
/// fail-closed behavior.
#[tauri::command]
pub async fn repair_vault(
    state: State<'_, Mutex<VaultSession>>,
    folder_path: String,
    password: Password,
    approvals: Vec<ApprovedWideningArg>,
) -> Result<ManifestDto, AppError> {
    repair_vault_impl(state.inner(), &folder_path, password.expose(), approvals)
}

/// Testable core. Synchronous, no Tauri runtime needed. Runs the bridge's
/// Argon2id repair with the session mutex released; see `repair_vault_core`.
pub fn repair_vault_impl(
    state: &Mutex<VaultSession>,
    folder_path: &str,
    password: &[u8],
    approvals: Vec<ApprovedWideningArg>,
) -> Result<ManifestDto, AppError> {
    repair_vault_core(
        state,
        folder_path,
        approvals,
        |folder, device_uuid, approvals| {
            secretary_ffi_bridge::repair_vault_with_password(
                folder,
                password,
                device_uuid,
                now_ms(),
                approvals,
            )
        },
    )
}

/// The `unlock` two-stage acquire (#144), applied to repair (#852) so the
/// Argon2id KDF inside `repair` never runs under the session mutex:
///
/// 1. under the mutex: the #353 approval gate, then
///    [`VaultSession::begin_repair`], which reserves the unlock slot, so a
///    repair overlapping an unlock (or another repair) is refused up front,
///    and keeps it reserved past a `lock()` until `repair` returns (#962);
/// 2. mutex released: path validation, `approvals` decoding (bad hex/length
///    folds to `AppError::InvalidArgument` before any bridge call), the
///    per-vault device UUID, then `repair`;
/// 3. under the mutex again: [`VaultSession::finish_repair`], then the
///    [`ManifestDto`] of the opened session.
///
/// `approvals` (#374) is the consented recipient-widening set the
/// user approved after reviewing a `preview_repair` result; an empty vec
/// preserves the pre-#374 fail-closed behavior (every widening rejected).
fn repair_vault_core(
    state: &Mutex<VaultSession>,
    folder_path: &str,
    approvals: Vec<ApprovedWideningArg>,
    repair: impl FnOnce(
        &Path,
        &[u8; 16],
        &[FfiApprovedWidening],
    ) -> Result<OpenVaultOutput, FfiVaultError>,
) -> Result<ManifestDto, AppError> {
    let folder = PathBuf::from(folder_path);
    let (reservation, device_data_dir) = {
        let mut session = lock_session(state)?;
        // #353: the folder must be one the user picked via pick_vault_folder.
        if !session.is_path_approved(PathPurpose::VaultFolder, &folder, MatchMode::Exact) {
            return Err(AppError::PathNotApproved {
                path: folder_path.to_string(),
            });
        }
        let reservation = UnlockReservation::begin_repair(state, &mut session)?;
        (reservation, session.device_data_dir_clone())
    };
    validate_vault_path(&folder, folder_path)?;

    let approvals: Vec<FfiApprovedWidening> = approvals
        .into_iter()
        .map(convert_approval)
        .collect::<Result<Vec<_>, _>>()?;

    // The `vault_uuid` read here comes from the UNVERIFIED plaintext
    // `vault.toml` (repair genuinely needs `device_uuid` as an *input*
    // before the open, so we cannot source it from the post-open verified
    // manifest like `unlock` does). This is fail-closed: that same
    // `vault_uuid` is bound into the unlock-time AEAD as associated data
    // (the `wrap_pw` AAD), so a tampered `vault.toml` `vault_uuid` fails
    // the AEAD auth tag and makes repair fail before any manifest write.
    // (The guard is the unlock AAD binding, NOT `ManifestVaultUuidMismatch`,
    // which only cross-checks manifest body vs header.) The only cost on a
    // tampered toml is a cosmetic spurious device-uuid file. Resolving it
    // outside the mutex is safe: the reserved slot refuses every other
    // unlock or repair while it is held, even past a mid-flight `lock()`
    // (#962), and the file write is `persist_noclobber` besides.
    let vault_uuid = read_vault_uuid_from_toml(&folder)?;
    let device_uuid = settings::load_or_create_device_uuid_in(&device_data_dir, &vault_uuid)?;

    let repaired = repair(&folder, &device_uuid, &approvals);

    let mut session = lock_session(state)?;
    reservation.finish(&mut session, |s, ticket| {
        s.finish_repair(ticket, &folder, device_uuid, repaired)
    })?;

    session.with_unlocked(|u| {
        Ok(ManifestDto::from_manifest_with_warnings(
            &u.manifest,
            u.pending_warnings.clone(),
        ))
    })
}

/// Tauri-side entry point for the read-only repair preview (#374).
/// Thin delegating shell; logic lives in [`preview_repair_impl`].
#[tauri::command]
pub async fn preview_repair(
    state: State<'_, Mutex<VaultSession>>,
    folder_path: String,
    password: Password,
) -> Result<RepairPreviewDto, AppError> {
    preview_repair_impl(state.inner(), &folder_path, password.expose())
}

/// Testable core. Synchronous, no Tauri runtime needed. Runs the bridge's
/// Argon2id preview with the session mutex released; see
/// `preview_repair_core`.
pub fn preview_repair_impl(
    state: &Mutex<VaultSession>,
    folder_path: &str,
    password: &[u8],
) -> Result<RepairPreviewDto, AppError> {
    preview_repair_core(state, folder_path, |folder| {
        secretary_ffi_bridge::preview_repair_with_password(folder, password)
    })
}

/// Preview crash residue in a vault authenticated by password, WITHOUT
/// unlocking it (#374). Read-only: writes nothing to disk, populates
/// no session state, and needs no per-vault device UUID (a preview isn't
/// scoped to any one device's crash residue). Powers the "Repair now?"
/// informed-consent prompt: the UI shows the returned recipient widenings
/// BEFORE the user picks which ones to approve via `repair_vault`.
///
/// The same `VaultFolder` approval gate as `repair_vault_impl` runs under
/// the session mutex, which is released before `preview`'s Argon2id KDF
/// (#852). The preview still holds the unlock slot while it runs, so a
/// repair cannot start alongside it (the shared mutex used to guarantee
/// that). It writes nothing, so a mid-flight `lock()` frees its slot at
/// once (the module doc covers the repair case), and it installs nothing,
/// so the slot is simply abandoned when the reservation drops.
fn preview_repair_core(
    state: &Mutex<VaultSession>,
    folder_path: &str,
    preview: impl FnOnce(&Path) -> Result<FfiRepairPreview, FfiVaultError>,
) -> Result<RepairPreviewDto, AppError> {
    let folder = PathBuf::from(folder_path);
    let _reservation = {
        let mut session = lock_session(state)?;
        // #353: the folder must be one the user picked via pick_vault_folder.
        if !session.is_path_approved(PathPurpose::VaultFolder, &folder, MatchMode::Exact) {
            return Err(AppError::PathNotApproved {
                path: folder_path.to_string(),
            });
        }
        UnlockReservation::begin(state, &mut session)?
    }; // ← mutex dropped here, before Argon2id
    validate_vault_path(&folder, folder_path)?;

    Ok(RepairPreviewDto::from(preview(&folder)?))
}

#[cfg(test)]
mod tests;
