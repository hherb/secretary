//! The unlock slot: `VaultSession`'s password unlock and repair entry points,
//! and the ticket machinery that lets their KDF run with the session mutex
//! released (#144, #962). Split out of `session/mod.rs` (#1001); the types
//! these methods work on (`VaultSession`, `UnlockTicket`, `InFlight`) stay
//! there, as does `lock()`, which cancels the attempt holding the slot.

use std::path::Path;

use secretary_ffi_bridge::vault::open_vault_with_password;
use secretary_ffi_bridge::{FfiVaultError, OpenVaultOutput};

use super::{InFlight, UnlockTicket, VaultSession};
use crate::errors::AppError;
use crate::settings;

impl VaultSession {
    /// Attempt to unlock with a password. On success, populates `inner` with
    /// the bridge handles + the per-vault device UUID + the loaded settings.
    /// On failure, leaves the session locked and returns the typed error.
    ///
    /// Settings load failures (corrupt record, unknown version, IO error
    /// reading the block) are logged via `tracing::warn!` and fall back to
    /// `Settings::default()` — a broken settings record must not block
    /// vault access, since the user's only recourse is the Settings dialog
    /// which is itself gated on a successful unlock.
    pub fn unlock(&mut self, folder: &Path, password: &[u8]) -> Result<(), AppError> {
        self.unlock_with(folder, || open_vault_with_password(folder, password))
    }

    /// Shared body of [`Self::unlock`] and the reset-sync-state unlock (#746):
    /// `open` produces the bridge handles (it runs only while locked), then the
    /// per-vault device UUID is resolved from the verified manifest and the
    /// session is populated exactly as for an ordinary unlock. If that
    /// resolution fails after a reset, the baseline already holds the clock
    /// the user accepted, so a retry opens normally.
    ///
    /// This form runs `open` while `self` is borrowed, i.e. under the caller's
    /// session mutex. The IPC commands instead split it into
    /// [`Self::begin_unlock`] / [`Self::finish_unlock`] so the Argon2id KDF in
    /// `open` runs with the mutex released (#144).
    pub fn unlock_with(
        &mut self,
        folder: &Path,
        open: impl FnOnce() -> Result<OpenVaultOutput, FfiVaultError>,
    ) -> Result<(), AppError> {
        let ticket = self.begin_unlock()?;
        self.finish_unlock(ticket, folder, open())
    }

    /// #144, stage 1 of a two-stage unlock: reserve the unlock slot. Rejects
    /// with `AlreadyUnlocked` when a vault is unlocked OR another unlock is
    /// already in flight, and with `RepairFinishing` when a cancelled repair
    /// still holds the slot (#962, #989), so overlapping unlocks are refused
    /// deterministically. The caller then runs the open with the session
    /// mutex released and hands its result to [`Self::finish_unlock`] — or,
    /// on any exit that never reaches it, to [`Self::abandon_unlock`].
    pub fn begin_unlock(&mut self) -> Result<UnlockTicket, AppError> {
        self.reserve_slot(false)
    }

    /// #962: [`Self::begin_unlock`] for a repair, which writes the vault
    /// folder. A `lock()` still cancels it, but keeps the slot reserved
    /// until the cancelled repair's finish or abandon, so no new unlock,
    /// repair or preview starts while it may still be writing.
    pub fn begin_repair(&mut self) -> Result<UnlockTicket, AppError> {
        self.reserve_slot(true)
    }

    fn reserve_slot(&mut self, repair: bool) -> Result<UnlockTicket, AppError> {
        if self.inner.is_some() || self.unlock_in_flight.is_some() {
            return Err(AppError::AlreadyUnlocked);
        }
        // #989: the vault is locked here; only a cancelled repair holds the slot.
        if self.cancelled_repair.is_some() {
            return Err(AppError::RepairFinishing);
        }
        self.next_unlock_ticket += 1;
        self.unlock_in_flight = Some(InFlight {
            ticket: self.next_unlock_ticket,
            repair,
        });
        Ok(UnlockTicket(self.next_unlock_ticket))
    }

    /// #144, stage 2: release the slot and, if the open succeeded, populate
    /// the session exactly as an ordinary unlock does. A ticket that is no
    /// longer current — `lock()` ran while the KDF did — reports
    /// `NotUnlocked` and drops `open`'s handles (the bridge wipes them on
    /// drop): a lock that lands mid-unlock wins, as it did when the KDF held
    /// the mutex and the lock simply waited for it.
    pub fn finish_unlock(
        &mut self,
        ticket: UnlockTicket,
        folder: &Path,
        open: Result<OpenVaultOutput, FfiVaultError>,
    ) -> Result<(), AppError> {
        let output = self.claim_slot(ticket, open)?;
        let vault_uuid_bytes = output.manifest.vault_uuid();
        let device_uuid =
            settings::load_or_create_device_uuid_in(&self.device_data_dir, &vault_uuid_bytes)?;

        self.populate_unlocked(output, device_uuid, folder);
        Ok(())
    }

    /// #852: stage 2 of a password repair (#350/#374), the twin of
    /// [`Self::finish_unlock`] for a slot reserved by [`Self::begin_repair`].
    /// Unlike an unlock, the bridge's `repair_vault_with_password` takes
    /// `device_uuid` as an *input* (it needs it to know which device's crash
    /// residue to adopt), so the caller resolves it from the plaintext
    /// `vault.toml` before the open and hands it in here, instead of it being
    /// read off the post-open manifest.
    pub fn finish_repair(
        &mut self,
        ticket: UnlockTicket,
        folder: &Path,
        device_uuid: [u8; 16],
        repaired: Result<OpenVaultOutput, FfiVaultError>,
    ) -> Result<(), AppError> {
        let output = self.claim_slot(ticket, repaired)?;
        self.populate_unlocked(output, device_uuid, folder);
        Ok(())
    }

    /// Shared head of the two `finish_*` stages: release the slot `ticket`
    /// holds, or report `NotUnlocked` if `lock()` cancelled it (releasing a
    /// cancelled repair's hold, #962), then surface the open's error. A
    /// stale ticket drops `open`'s handles (the bridge wipes them on drop).
    fn claim_slot(
        &mut self,
        ticket: UnlockTicket,
        open: Result<OpenVaultOutput, FfiVaultError>,
    ) -> Result<OpenVaultOutput, AppError> {
        if !self.holds_slot(&ticket) {
            self.release_cancelled_repair(&ticket);
            return Err(AppError::NotUnlocked);
        }
        self.unlock_in_flight = None;
        let output = open?;
        // Unreachable while every installer holds the slot (begin_unlock
        // refuses when `inner` is set); kept so a future installer that
        // skips it cannot silently replace a live session.
        if self.inner.is_some() {
            return Err(AppError::AlreadyUnlocked);
        }
        Ok(output)
    }

    /// #144: release the slot `ticket` reserved, if it still holds it —
    /// including a cancelled repair's hold (#962). A no-op for a ticket
    /// already finished, or a cancelled unlock or preview, so a later
    /// attempt's reservation is never released by an earlier one.
    pub fn abandon_unlock(&mut self, ticket: &UnlockTicket) {
        if self.holds_slot(ticket) {
            self.unlock_in_flight = None;
        }
        self.release_cancelled_repair(ticket);
    }

    fn holds_slot(&self, ticket: &UnlockTicket) -> bool {
        self.unlock_in_flight.map(|f| f.ticket) == Some(ticket.0)
    }

    fn release_cancelled_repair(&mut self, ticket: &UnlockTicket) {
        if self.cancelled_repair == Some(ticket.0) {
            self.cancelled_repair = None;
        }
    }
}
