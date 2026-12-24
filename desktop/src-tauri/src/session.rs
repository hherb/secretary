//! `VaultSession` — the live cryptographic state holder.
//!
//! See spec §6 (vault session lifecycle) for the full state machine. The
//! disciplines this module enforces:
//!
//! - `UnlockedSession::Drop` calls `manifest.wipe()` BEFORE `identity.wipe()`
//!   so any signature material the manifest holds is gone before the
//!   identity keys themselves are zeroized.
//! - `unlock()` rejects with `AlreadyUnlocked` if a session is in progress,
//!   and so does `begin_unlock()` while another unlock's KDF is running
//!   outside the session mutex (#144), or while a repair that `lock()`
//!   cancelled may still be writing the vault folder (#962).
//! - `notify_activity()` is a silent no-op when locked.
//! - `with_unlocked<F>(f)` is the only path commands have to reach into
//!   the unlocked state — borrows the manifest immutably, returns `f`'s
//!   output or `AppError::NotUnlocked`.
//! - `device_data_dir` is injected at construction time so integration
//!   tests can drive a `TempDir`; `main.rs`'s startup wiring threads
//!   `dirs::data_dir()` once at process startup.

use std::path::{Path, PathBuf};

use secretary_ffi_bridge::vault::open_vault_with_password;
use secretary_ffi_bridge::{FfiVaultError, OpenVaultManifest, OpenVaultOutput, UnlockedIdentity};

use crate::auto_lock::{now_ms, IdleTracker};
use crate::errors::{AppError, AppWarning};
use crate::path_auth::{MatchMode, PathApprovals, PathPurpose};
use crate::recent_vault;
use crate::settings::{self, Settings};

/// The complete unlocked-state bundle. `Drop` wipes both bridge handles in
/// the documented order. Never construct directly — only via
/// [`VaultSession::unlock`].
pub struct UnlockedSession {
    pub identity: UnlockedIdentity,
    pub manifest: OpenVaultManifest,
    pub settings: Settings,
    /// Persistent per-vault device UUID, loaded/generated on unlock from
    /// `<device_data_dir>/secretary-desktop/devices/<vault_uuid_hex>.dev`.
    /// Required by the bridge's `save_block` for vector-clock semantics.
    pub device_uuid: [u8; 16],
    /// Non-fatal warnings produced during unlock (clamped-on-load values,
    /// unknown settings version, settings record shape mismatch). Logged
    /// via `tracing::warn!` at unlock time so they're visible in stderr;
    /// also retained here so the unlock command's `ManifestDto` carries them
    /// to the frontend as a banner without an extra vault read.
    pub pending_warnings: Vec<AppWarning>,
    /// Absolute path the vault was opened from (re-auth, purge residue
    /// checks). Plain value, no secret material — the
    /// `Drop` order (manifest.wipe → identity.wipe) is unaffected.
    pub vault_folder: PathBuf,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        // Order matters: the manifest holds signature material that references
        // the identity (verified owner card, IBK clone). Wipe the manifest
        // first so its inner state is gone before the identity itself is
        // zeroized — keeps the bridge's per-handle zeroize-on-drop discipline
        // intact even under panics.
        //
        // Both `wipe()` calls take `&self` (the bridge handles use interior
        // mutability via `Mutex<Option<_>>`), so `Drop` taking `&mut self`
        // is more access than strictly needed but matches the standard
        // Rust idiom.
        self.manifest.wipe();
        self.identity.wipe();
        // `settings` and `device_uuid` are plain value types with no secret
        // material; default Drop is sufficient.
    }
}

/// Outer session state. Wraps `UnlockedSession` in an `Option` so the
/// locked state is `inner = None`. `main.rs` registers this as
/// `tauri::State<Mutex<VaultSession>>`; `main::auto_lock_timer_loop` takes
/// the same mutex each tick to check `should_auto_lock`.
pub struct VaultSession {
    inner: Option<UnlockedSession>,
    idle: IdleTracker,
    /// Parent directory for per-vault device UUID files. Injected at
    /// construction time so integration tests can drive a `TempDir` rather
    /// than polluting `~/Library/Application Support/`. Production callers
    /// pass `dirs::data_dir().expect("platform data_dir")` at app startup.
    device_data_dir: PathBuf,
    /// Paths approved via a backend `pick_*` dialog (#353). Independent of
    /// `inner` so it is reachable while locked (create/probe/unlock and their
    /// pickers all run locked). Cleared on `lock()`.
    approvals: PathApprovals,
    /// #144: the password unlock (or repair, or preview) whose KDF is
    /// running with the session mutex released, if any. `lock()` clears it,
    /// cancelling that attempt.
    unlock_in_flight: Option<InFlight>,
    /// #962: ticket of a repair `lock()` cancelled. Its bridge call may still
    /// be writing the vault folder, so unlike a cancelled unlock or preview
    /// it keeps the slot reserved until its finish or abandon releases it.
    cancelled_repair: Option<u64>,
    /// Source of [`UnlockTicket`] values; never reused within a process, so a
    /// ticket cancelled by `lock()` cannot match a later attempt's.
    next_unlock_ticket: u64,
}

/// The attempt holding the unlock slot: its ticket, and whether it is a
/// repair (#962), which a `lock()` leaves holding the slot.
#[derive(Clone, Copy)]
struct InFlight {
    ticket: u64,
    repair: bool,
}

/// #144: proof that [`VaultSession::begin_unlock`] reserved the unlock slot.
/// Opaque outside this module, so it cannot be forged.
#[derive(Debug)]
pub struct UnlockTicket(u64);

impl VaultSession {
    /// Build a fresh locked session that will store per-vault device UUIDs
    /// under `device_data_dir`. The directory does not need to exist yet —
    /// [`settings::load_or_create_device_uuid_in`] creates the
    /// `secretary-desktop/devices/` subtree on first save.
    pub fn new(device_data_dir: PathBuf) -> Self {
        Self {
            inner: None,
            idle: IdleTracker::new(now_ms()),
            device_data_dir,
            approvals: PathApprovals::default(),
            unlock_in_flight: None,
            cancelled_repair: None,
            next_unlock_ticket: 0,
        }
    }

    /// `true` while a vault is unlocked; `false` from construction and after
    /// every `lock()` / auto-lock.
    pub fn is_unlocked(&self) -> bool {
        self.inner.is_some()
    }

    /// Last UI-activity timestamp (Unix milliseconds). Stays valid across
    /// the locked/unlocked transition; the timer thread reads it under the
    /// session mutex each tick.
    pub fn last_activity_ms(&self) -> u64 {
        self.idle.last_activity_ms
    }

    /// Absolute folder the current vault was opened from, or `None` if locked.
    /// Used by `verify_password` to re-run `open_vault_with_password` against
    /// the same folder for write re-auth.
    pub fn vault_folder(&self) -> Option<std::path::PathBuf> {
        self.inner.as_ref().map(|u| u.vault_folder.clone())
    }

    /// Current vault's 16-byte UUID, or `None` if locked. Keys the per-vault
    /// desktop-local presence preference (#277) — the same identifier
    /// already used to key the per-vault device-UUID file
    /// (`settings::device_uuid_path_in`).
    ///
    /// `OpenVaultManifest::vault_uuid()` returns `Vec<u8>` (mirrors the
    /// uniffi/pyo3 projections); narrowing to `[u8; 16]` is infallible in
    /// practice — an opened vault's manifest UUID is always 16 bytes (see
    /// `commands::shared::vault_uuid_bytes_16`, which asserts the same
    /// invariant with a typed `Internal` error rather than folding to
    /// `None`). Here the two failure shapes (locked vs. a length mismatch
    /// that cannot occur for a successfully opened vault) are
    /// indistinguishable to every caller of this accessor — both route to
    /// `AppError::NotUnlocked` — so collapsing both to `None` via
    /// `try_into().ok()` is safe.
    pub fn vault_uuid(&self) -> Option<[u8; 16]> {
        self.inner
            .as_ref()
            .and_then(|u| u.manifest.vault_uuid().try_into().ok())
    }

    /// Parent directory for per-vault device-UUID (and, per #277, presence-
    /// preference) files. Unlike `vault_folder()`, this is not part of
    /// `inner` — it is present regardless of lock state, since it was
    /// injected at construction (see [`VaultSession::new`]). Returns an
    /// owned clone so callers can release the session mutex before doing
    /// file IO, mirroring the mutex-early-release pattern in
    /// `verify_password_impl`.
    pub fn device_data_dir_clone(&self) -> std::path::PathBuf {
        self.device_data_dir.clone()
    }

    /// Current settings, or `Settings::default()` if locked.
    ///
    /// Returning a defensive default on the locked path (rather than
    /// panicking) lets the IPC layer race-safely surface "current value"
    /// to the frontend without coordinating a lock-state check first;
    /// the locked-state value is never displayed in practice because the
    /// Settings dialog itself is gated on `is_unlocked`.
    pub fn current_settings(&self) -> Settings {
        self.inner.as_ref().map(|u| u.settings).unwrap_or_default()
    }

    /// Non-fatal warnings produced during the most recent unlock. Empty
    /// while locked or when the settings record was clean. The unlock
    /// command copies the same warnings into its `ManifestDto` so the
    /// frontend can render a banner alongside the manifest view.
    pub fn pending_warnings(&self) -> Vec<AppWarning> {
        self.inner
            .as_ref()
            .map(|u| u.pending_warnings.clone())
            .unwrap_or_default()
    }

    /// Mark UI activity. Silent no-op when locked — the timer thread is
    /// the only thing reading `last_activity_ms` while locked, and it
    /// shouldn't observe "user is active" inputs after the vault is gone.
    pub fn notify_activity(&mut self) {
        if self.inner.is_some() {
            self.idle.notify(now_ms());
        }
    }

    /// Record a dialog-approved path for `purpose` (#353). `canonical` must be
    /// `path_auth::canonicalize_for_auth` output.
    pub fn approve_path(&mut self, purpose: PathPurpose, canonical: std::path::PathBuf) {
        self.approvals.approve(purpose, canonical);
    }

    /// Non-clobbering variant for non-gesture seeders (#446): records the
    /// approval only if `purpose` has no slot yet, returning whether it landed.
    /// A path the user actually picked always beats a stored one.
    pub fn approve_path_if_vacant(
        &mut self,
        purpose: PathPurpose,
        canonical: std::path::PathBuf,
    ) -> bool {
        self.approvals.approve_if_vacant(purpose, canonical)
    }

    /// True iff `requested` is authorized for `purpose` under `mode` (#353).
    pub fn is_path_approved(
        &self,
        purpose: PathPurpose,
        requested: &std::path::Path,
        mode: MatchMode,
    ) -> bool {
        self.approvals.is_authorized(purpose, requested, mode)
    }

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
    /// already in flight (or a cancelled repair still holds the slot,
    /// #962), so overlapping unlocks are refused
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
        if self.inner.is_some()
            || self.unlock_in_flight.is_some()
            || self.cancelled_repair.is_some()
        {
            return Err(AppError::AlreadyUnlocked);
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

    /// Shared post-open tail for `unlock` and `repair`: loads settings
    /// (falling back to defaults on a corrupt/unreadable settings record,
    /// logging via `tracing::warn!` rather than blocking vault access),
    /// populates `inner`, resets the idle tracker, and clears the spent
    /// dialog approvals (#353). Both callers have already produced an
    /// `OpenVaultOutput` and resolved `device_uuid` by the time they call
    /// this — the only difference between them is *how* `device_uuid` was
    /// obtained (post-open manifest vs. pre-open `vault.toml` read).
    fn populate_unlocked(
        &mut self,
        output: secretary_ffi_bridge::OpenVaultOutput,
        device_uuid: [u8; 16],
        folder: &Path,
    ) {
        let (settings_val, pending_warnings) =
            match settings::load_from_vault(&output.identity, &output.manifest) {
                Ok((s, warnings)) => {
                    for w in &warnings {
                        tracing::warn!(
                            warning = ?w,
                            "non-fatal settings load issue during unlock"
                        );
                    }
                    (s, warnings)
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "settings load failed during unlock; falling back to defaults"
                    );
                    (Settings::default(), Vec::new())
                }
            };

        // #376 operator signal: flag ciphertext lingering in blocks/ that the
        // signed manifest no longer lists — a trashed block whose best-effort
        // rename (and every subsequent open-time sweep) failed, a legacy
        // pre-#293 trash entry the sweep can never touch, or crash residue of
        // an uncommitted save. NOTE: with a file-sync backend
        // (Dropbox/iCloud/Syncthing) an incoming block can also propagate
        // ahead of the updated manifest, so an unlisted file is not always
        // deletion/crash residue — the wording is deliberately non-committal.
        // Log-only: `open_vault` ignores unlisted files, so this is not a
        // consistency fault, but the bytes are on disk and were previously
        // invisible.
        for orphan in unlisted_block_files(folder, &output.manifest) {
            tracing::warn!(
                path = %orphan.display(),
                "block ciphertext on disk is not listed in the verified \
                 manifest: a trashed block whose physical move to trash/ \
                 failed, crash residue of an uncommitted save, or an incoming \
                 block from a file-sync backend not yet reflected in this \
                 manifest; if it is a deleted block it remains decryptable \
                 until relocated (#376)"
            );
        }

        self.inner = Some(UnlockedSession {
            identity: output.identity,
            manifest: output.manifest,
            settings: settings_val,
            device_uuid,
            pending_warnings,
            vault_folder: folder.to_path_buf(),
        });
        // Reset the idle tracker to "now" so an old (pre-unlock) timestamp
        // doesn't trigger an immediate auto-lock on the first timer tick.
        self.idle = IdleTracker::new(now_ms());
        // #353: a successful unlock consumes the pre-unlock dialog approvals.
        // The `VaultFolder` slot that authorized this unlock is spent — no
        // legitimate unlocked-session flow needs it (create/probe run from the
        // locked wizard with a fresh pick; import/export pick their own slots
        // post-unlock). Clearing here (not just on `lock()`) prevents a webview
        // compromised *after* unlock from reusing the last-picked folder to
        // create in, or enumerate subfolders of, that subtree without a fresh
        // user pick. Runs after the caller's approval gate has already passed.
        self.approvals.clear();

        // #446: record the folder as the most recently opened vault so the
        // next launch's unlock dialog can pre-fill it. Only reachable after a
        // successful open (both `unlock` and `repair` funnel through here), so
        // failed guesses are never logged. Best-effort: a failed write of this
        // UX nicety must not fail — or roll back — an unlock that already
        // succeeded. Stored as given (the approval gate already vetted it);
        // the pre-fill side (`use_recent_vault`) re-canonicalizes and
        // re-validates on read, so no normalization is needed here.
        if let Err(e) = recent_vault::save_recent_in(&self.device_data_dir, folder) {
            tracing::warn!(
                error = %e,
                "failed to record recent vault after unlock; pre-fill \
                 will fall back to the previous record (or none)"
            );
        }
    }

    /// Explicit lock — drops `inner`, triggering the `UnlockedSession` Drop
    /// chain (manifest.wipe → identity.wipe). Idempotent: locking an
    /// already-locked session is a no-op. Also cancels an in-flight unlock
    /// (#144), whose [`Self::finish_unlock`] then reports `NotUnlocked`. A
    /// cancelled repair keeps the slot reserved until it returns (#962).
    pub fn lock(&mut self) {
        self.inner = None;
        self.approvals.clear();
        if let Some(InFlight {
            ticket,
            repair: true,
        }) = self.unlock_in_flight.take()
        {
            self.cancelled_repair = Some(ticket);
        }
    }

    /// Persist new settings to the vault. Validates bounds via
    /// [`settings::save_to_vault`] (which calls
    /// `settings::validate_save_value` before the bridge's `save_block`);
    /// on success, updates the in-memory `inner.settings` to match disk.
    pub fn set_settings(&mut self, new_settings: &Settings) -> Result<(), AppError> {
        self.with_unlocked_mut(|u| {
            settings::save_to_vault(&u.identity, &u.manifest, u.device_uuid, new_settings)?;
            u.settings = *new_settings;
            Ok(())
        })
    }

    /// Check if the session should auto-lock now. Called by the timer thread
    /// (`main::auto_lock_timer_loop`) under the session mutex each tick.
    pub fn should_auto_lock(&self, threshold_ms: u64) -> bool {
        self.is_unlocked() && self.idle.is_expired(threshold_ms, now_ms())
    }

    /// Run a closure with read access to the unlocked state. Returns
    /// [`AppError::NotUnlocked`] if the session is locked.
    pub fn with_unlocked<F, T>(&self, f: F) -> Result<T, AppError>
    where
        F: FnOnce(&UnlockedSession) -> Result<T, AppError>,
    {
        match &self.inner {
            Some(u) => f(u),
            None => Err(AppError::NotUnlocked),
        }
    }

    /// Mutable variant for save-path commands (settings persistence).
    /// Returns [`AppError::NotUnlocked`] if the session is locked.
    pub fn with_unlocked_mut<F, T>(&mut self, f: F) -> Result<T, AppError>
    where
        F: FnOnce(&mut UnlockedSession) -> Result<T, AppError>,
    {
        match &mut self.inner {
            Some(u) => f(u),
            None => Err(AppError::NotUnlocked),
        }
    }

    /// Test helper: rewind the idle tracker so the session is expired against
    /// any positive `threshold_ms`. Used by `tests/session_integration.rs`
    /// to drive the auto-lock timer's `AutoLocked` path without sleeping.
    ///
    /// `#[doc(hidden)] pub fn` is the project workaround for `#[cfg(test)]`
    /// items not reaching integration tests (they're a separate compilation
    /// unit). Production code must NEVER call this — the `_for_test` suffix
    /// is the only marker; the doc-hidden flag keeps it out of rustdoc.
    #[doc(hidden)]
    pub fn force_expire_idle_tracker_for_test(&mut self) {
        self.idle.last_activity_ms = 0;
    }
}

/// #376: block-ciphertext files sitting in `blocks/` that the freshly-opened
/// (verified) manifest does not list as live blocks. Typically each is
/// logically deleted (or never committed) but physically present — still
/// wrapped to its recipients, i.e. decryptable — because the best-effort
/// `blocks/ → trash/` rename in core `trash_block` / the open-time sweep
/// failed (EXDEV cross-filesystem trash dir, permissions), because it is a
/// legacy pre-#293 trash entry the sweep never attempts, or because a
/// crashed save never reached its manifest commit. It can ALSO be a benign
/// incoming block that a file-sync backend (Dropbox/iCloud/Syncthing)
/// propagated ahead of the updated manifest — the scan cannot distinguish
/// the two, so callers must treat a hit as "worth a look", not proof of
/// residue. Pure scan (no logging) so it is unit-testable;
/// `populate_unlocked` logs each returned path.
///
/// Filenames are reconstructed from core's canonical formatting helpers, so
/// the comparison stays pinned to the on-disk layout's single source of
/// truth. Non-block files (e.g. atomic-write temp files) are ignored. A
/// missing/unreadable `blocks/` dir yields an empty list — a fresh vault has
/// no blocks dir and nothing to report.
pub fn unlisted_block_files(vault_folder: &Path, manifest: &OpenVaultManifest) -> Vec<PathBuf> {
    use secretary_core::vault::{format_uuid_hyphenated, BLOCKS_SUBDIR, BLOCK_FILE_EXTENSION};
    let blocks_dir = vault_folder.join(BLOCKS_SUBDIR);
    let Ok(entries) = std::fs::read_dir(&blocks_dir) else {
        return Vec::new();
    };
    let live: std::collections::HashSet<String> = manifest
        .block_summaries()
        .iter()
        .map(|b| {
            format!(
                "{}{}",
                format_uuid_hyphenated(&b.block_uuid),
                BLOCK_FILE_EXTENSION
            )
        })
        .collect();
    let mut orphans: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            (name.ends_with(BLOCK_FILE_EXTENSION) && !live.contains(&name))
                .then(|| blocks_dir.join(name))
        })
        .collect();
    orphans.sort();
    orphans
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path_auth::{canonicalize_for_auth, MatchMode, PathPurpose};
    use tempfile::tempdir;

    #[test]
    fn approved_path_authorizes_then_lock_clears_it() {
        let dir = tempdir().unwrap();
        let mut session = VaultSession::new(std::env::temp_dir());
        session.approve_path(
            PathPurpose::VaultFolder,
            canonicalize_for_auth(dir.path()).unwrap(),
        );
        assert!(session.is_path_approved(PathPurpose::VaultFolder, dir.path(), MatchMode::Exact));
        session.lock();
        assert!(!session.is_path_approved(PathPurpose::VaultFolder, dir.path(), MatchMode::Exact));
    }

    /// #277: `vault_uuid()` is `None` while locked — mirrors every other
    /// `inner`-derived accessor (`vault_folder()`, `pending_warnings()`).
    /// The unlocked case (`Some([u8; 16])`) is covered by
    /// `tests/session_integration.rs` since it needs a real unlock against
    /// the golden vault.
    #[test]
    fn vault_uuid_is_none_while_locked() {
        let session = VaultSession::new(std::env::temp_dir());
        assert_eq!(session.vault_uuid(), None);
    }

    fn failed_open() -> Result<OpenVaultOutput, FfiVaultError> {
        Err(FfiVaultError::WrongPasswordOrCorrupt)
    }

    /// #144: a second unlock cannot start while one is running its KDF
    /// outside the mutex, and a finished attempt frees the slot.
    #[test]
    fn an_in_flight_unlock_rejects_an_overlapping_one_until_finished() {
        let dir = tempdir().unwrap();
        let mut session = VaultSession::new(std::env::temp_dir());
        let ticket = session.begin_unlock().expect("first begin");
        assert!(matches!(
            session.begin_unlock(),
            Err(AppError::AlreadyUnlocked)
        ));
        let err = session
            .finish_unlock(ticket, dir.path(), failed_open())
            .expect_err("failed open");
        assert!(matches!(err, AppError::WrongPassword), "got {err:?}");
        assert!(!session.is_unlocked());
        session.begin_unlock().expect("slot freed after finish");
    }

    /// #144: `lock()` landing mid-KDF wins — the in-flight attempt is
    /// cancelled and reports `NotUnlocked`, whatever its open produced.
    #[test]
    fn lock_cancels_an_in_flight_unlock() {
        let dir = tempdir().unwrap();
        let mut session = VaultSession::new(std::env::temp_dir());
        let stale = session.begin_unlock().unwrap();
        session.lock();
        let fresh = session.begin_unlock().expect("lock freed the slot");
        let err = session
            .finish_unlock(stale, dir.path(), failed_open())
            .expect_err("stale ticket");
        assert!(matches!(err, AppError::NotUnlocked), "got {err:?}");
        // The stale finish must not have released the newer attempt's slot.
        assert!(matches!(
            session.begin_unlock(),
            Err(AppError::AlreadyUnlocked)
        ));
        session.abandon_unlock(&fresh);
        session.begin_unlock().expect("abandon freed the slot");
    }

    /// #144: abandoning a stale ticket is a no-op on the current attempt.
    #[test]
    fn abandoning_a_stale_ticket_leaves_the_current_attempt_alone() {
        let mut session = VaultSession::new(std::env::temp_dir());
        let stale = session.begin_unlock().unwrap();
        session.lock();
        let _current = session.begin_unlock().unwrap();
        session.abandon_unlock(&stale);
        assert!(matches!(
            session.begin_unlock(),
            Err(AppError::AlreadyUnlocked)
        ));
    }

    /// #962: a repair that `lock()` cancels may still be writing the vault
    /// folder, so it keeps the slot reserved — no unlock or repair starts —
    /// until its own finish releases it.
    #[test]
    fn lock_keeps_a_cancelled_repair_reserved_until_it_finishes() {
        let dir = tempdir().unwrap();
        let mut session = VaultSession::new(std::env::temp_dir());
        let stale = session.begin_repair().unwrap();
        session.lock();
        for _ in 0..2 {
            // A second lock() must not free it either.
            assert!(matches!(
                session.begin_unlock(),
                Err(AppError::AlreadyUnlocked)
            ));
            assert!(matches!(
                session.begin_repair(),
                Err(AppError::AlreadyUnlocked)
            ));
            session.lock();
        }
        let err = session
            .finish_repair(stale, dir.path(), [0u8; 16], failed_open())
            .expect_err("stale ticket");
        assert!(matches!(err, AppError::NotUnlocked), "got {err:?}");
        session.begin_unlock().expect("finish freed the slot");
    }

    /// #962: the cancelled repair's reservation dropping (abandon) frees the
    /// slot too, and an unrelated stale ticket does not.
    #[test]
    fn abandoning_a_cancelled_repair_frees_the_slot() {
        let mut session = VaultSession::new(std::env::temp_dir());
        let older = session.begin_unlock().unwrap();
        session.lock();
        let repair = session.begin_repair().unwrap();
        session.lock();
        session.abandon_unlock(&older);
        assert!(matches!(
            session.begin_unlock(),
            Err(AppError::AlreadyUnlocked)
        ));
        session.abandon_unlock(&repair);
        session.begin_unlock().expect("abandon freed the slot");
    }

    /// #962: a repair that finishes normally frees the slot, and a
    /// `begin_repair` is refused while an unlock holds it.
    #[test]
    fn a_repair_reserves_the_slot_like_an_unlock() {
        let dir = tempdir().unwrap();
        let mut session = VaultSession::new(std::env::temp_dir());
        let unlock = session.begin_unlock().unwrap();
        assert!(matches!(
            session.begin_repair(),
            Err(AppError::AlreadyUnlocked)
        ));
        session.abandon_unlock(&unlock);
        let repair = session.begin_repair().unwrap();
        let err = session
            .finish_repair(repair, dir.path(), [0u8; 16], failed_open())
            .expect_err("failed repair");
        assert!(matches!(err, AppError::WrongPassword), "got {err:?}");
        // A finished repair leaves no trace: the next unlock, cancelled,
        // frees the slot at once (#144) rather than holding it like a repair.
        let _unlock = session.begin_unlock().expect("finish freed the slot");
        session.lock();
        session
            .begin_unlock()
            .expect("a cancelled unlock frees the slot");
    }

    /// #277: `device_data_dir_clone()` returns the same directory the
    /// session was constructed with, regardless of lock state (it isn't
    /// part of `inner`).
    #[test]
    fn device_data_dir_clone_returns_constructor_value() {
        let dir = tempdir().unwrap();
        let session = VaultSession::new(dir.path().to_path_buf());
        assert_eq!(session.device_data_dir_clone(), dir.path());
    }
}
