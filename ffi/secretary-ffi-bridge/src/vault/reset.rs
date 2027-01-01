//! "Reset sync state for this vault" (#746): the user-confirmed recovery from
//! [`FfiVaultError::RollbackDetected`], and from an open refused because the
//! saved state itself cannot be used ([`FfiVaultError::SyncStateCorrupt`] /
//! [`FfiVaultError::SyncStateVaultMismatch`], #753).
//!
//! A device whose saved §10 baseline dominates the disk cannot open the vault
//! (the open check refuses) and cannot sync (the pass returns
//! `RollbackRejected`). Before #730 a SilentMerge saved a clock it did not
//! write, so a device could reach that state with no attack involved. This
//! entry point lets the user accept the vault as it is on disk now.
//!
//! What it does, in order:
//! 1. A full password open: unlock, manifest decrypt and hybrid verify. A
//!    wrong password changes nothing.
//! 2. Under the per-vault lockfile, overwrite this vault's state file with the
//!    clock of the manifest it just verified. That is the baseline a sync pass
//!    would record, so §10 is armed again at once: a later open of an older
//!    snapshot is still refused, with no sync needed in between (desktop syncs
//!    only when asked).
//! 3. Return the open handles. The rollback check is deliberately skipped.
//!
//! It accepts whatever signed manifest is on disk, including a replayed older
//! one: that is what the user is confirming, and why it is a separate call
//! the apps reach only from those refusals, never automatically. The
//! master password is the re-authentication. A device-secret variant is
//! deliberately absent, so a biometric prompt alone cannot drop rollback
//! protection.
//!
//! It recovers an unusable state FILE (the new one is renamed over it), not an
//! unusable state DIR: with no access to the dir, or a directory in the file's
//! place, it fails with [`FfiVaultError::SyncFailed`] and changes nothing.

use std::path::Path;

use secretary_cli::state::{save, LockfileGuard, StateError};
use secretary_core::crypto::secret::SecretBytes;
use secretary_core::sync::SyncState;
use secretary_core::vault::Unlocker;

use super::orchestration::{split_core_open_vault, OpenVaultOutput};
use crate::error::FfiVaultError;
use crate::sync::pass::default_state_dir_or_err;
use crate::sync::status::map_state_error;

/// Open `folder` with its master password, then replace this device's sync
/// baseline for the vault with the verified manifest's clock, so the current
/// on-disk manifest is accepted. See the module docs for when the apps offer
/// it.
///
/// # Errors
///
/// The password open's errors (a wrong password, a corrupt vault), plus
/// [`FfiVaultError::SyncInProgress`] if a sync holds the lockfile and
/// [`FfiVaultError::SyncFailed`] if this platform has no sync-state dir or
/// the state file cannot be written. On any error the state file is left as
/// it was.
pub fn reset_sync_state_and_open_with_password(
    folder: &Path,
    password: &[u8],
) -> Result<OpenVaultOutput, FfiVaultError> {
    reset_sync_state_and_open_with_password_in(&default_state_dir_or_err()?, folder, password)
}

/// Explicit-`state_dir` form of [`reset_sync_state_and_open_with_password`],
/// for callers that pass their sync-state dir to every sync call (the uniffi
/// surface) and for tests.
pub fn reset_sync_state_and_open_with_password_in(
    state_dir: &Path,
    folder: &Path,
    password: &[u8],
) -> Result<OpenVaultOutput, FfiVaultError> {
    let pw = SecretBytes::new(password.to_vec());
    let core_out = secretary_core::vault::open_vault(folder, Unlocker::Password(&pw), None)?;
    let vault_uuid = core_out.manifest.vault_uuid;
    let _guard = LockfileGuard::acquire(state_dir, vault_uuid).map_err(map_state_error)?;
    // The decoder has already checked the clock is canonical, so `new` cannot
    // refuse it in practice; map it like any other state error if it does.
    let baseline = SyncState::new(vault_uuid, core_out.manifest.vector_clock.clone())
        .map_err(|e| map_state_error(StateError::Encode(e)))?;
    save(state_dir, &baseline).map_err(map_state_error)?;
    Ok(split_core_open_vault(core_out, folder.to_path_buf()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::orchestration::enforce_rollback_resistance_in;
    use secretary_cli::state::{load, state_file_path};
    use secretary_core::vault::{open_vault, VectorClockEntry};
    use secretary_test_utils::{
        copy_dir_to_tempdir, core_test_data_dir, golden_vault_001_password,
    };
    use tempfile::TempDir;

    /// The golden vault's password, read from its fixture at runtime (CodeQL
    /// flags literal passwords in tests).
    fn password() -> Vec<u8> {
        golden_vault_001_password()
    }

    /// A golden-vault copy plus a saved state in `state_dir` whose clock
    /// strictly dominates its manifest: the pre-#730 poisoned device. Returns
    /// the copy and the vault uuid.
    fn poisoned(state_dir: &Path) -> (TempDir, [u8; 16]) {
        let vault = copy_dir_to_tempdir(&core_test_data_dir().join("golden_vault_001"));
        let pw = SecretBytes::new(password());
        let open = open_vault(vault.path(), Unlocker::Password(&pw), None).unwrap();
        let mut ahead: Vec<VectorClockEntry> = open.manifest.vector_clock.clone();
        ahead.push(VectorClockEntry {
            device_uuid: [0xee; 16],
            counter: 1,
        });
        ahead.sort_by_key(|e| e.device_uuid);
        let uuid = open.manifest.vault_uuid;
        save(state_dir, &SyncState::new(uuid, ahead).unwrap()).unwrap();
        assert!(matches!(
            enforce_rollback_resistance_in(state_dir, &open),
            Err(FfiVaultError::RollbackDetected)
        ));
        (vault, uuid)
    }

    #[test]
    fn reset_recovers_a_device_whose_baseline_dominates_the_disk() {
        let state = tempfile::tempdir().unwrap();
        let (vault, uuid) = poisoned(state.path());

        let out =
            reset_sync_state_and_open_with_password_in(state.path(), vault.path(), &password())
                .expect("reset opens");
        assert_eq!(out.manifest.vault_uuid(), uuid.to_vec());

        // The baseline is re-armed at exactly the clock the reset verified.
        let pw = SecretBytes::new(password());
        let reopened = open_vault(vault.path(), Unlocker::Password(&pw), None).unwrap();
        assert_eq!(
            load(state.path(), uuid).unwrap().highest_vector_clock_seen,
            reopened.manifest.vector_clock
        );
        // The next ordinary open's rollback check now passes.
        assert!(enforce_rollback_resistance_in(state.path(), &reopened).is_ok());
    }

    /// #753: the same reset is the way out of an open refused because the
    /// state file itself is unusable. It replaces the file without reading it,
    /// so it works for each kind: undecodable, for another vault, unreadable.
    #[test]
    fn reset_replaces_an_unusable_baseline_and_rearms_the_check() {
        let garbage = |file: &Path| std::fs::write(file, b"not cbor").unwrap();
        let foreign = |file: &Path| {
            let other = SyncState::empty([0x5a; 16]).to_canonical_cbor().unwrap();
            std::fs::write(file, other).unwrap();
        };
        #[cfg(unix)]
        let unreadable = |file: &Path| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o000)).unwrap();
        };
        type Plant<'a> = &'a dyn Fn(&Path);
        let plants: &[(&str, Plant)] = &[
            ("garbage", &garbage),
            ("foreign", &foreign),
            #[cfg(unix)]
            ("unreadable", &unreadable),
        ];

        for (kind, plant) in plants {
            let state = tempfile::tempdir().unwrap();
            let (vault, uuid) = poisoned(state.path());
            let file = state_file_path(state.path(), uuid);
            plant(&file);
            if *kind == "unreadable" && std::fs::read(&file).is_ok() {
                continue; // root reads a mode-000 file, so there is no refusal to recover from
            }
            let pw = SecretBytes::new(password());
            let open = open_vault(vault.path(), Unlocker::Password(&pw), None).unwrap();
            let refusal = enforce_rollback_resistance_in(state.path(), &open).unwrap_err();
            assert!(
                matches!(
                    refusal,
                    FfiVaultError::SyncStateCorrupt { .. } | FfiVaultError::SyncStateVaultMismatch
                ),
                "{kind}: got {refusal:?}"
            );

            reset_sync_state_and_open_with_password_in(state.path(), vault.path(), &password())
                .unwrap_or_else(|e| panic!("{kind}: reset must open, got {e:?}"));

            assert_eq!(
                load(state.path(), uuid).unwrap().highest_vector_clock_seen,
                open.manifest.vector_clock,
                "{kind}"
            );
            assert!(
                enforce_rollback_resistance_in(state.path(), &open).is_ok(),
                "{kind}"
            );
        }
    }

    /// The limit in the module docs: a directory in the file's place cannot be
    /// renamed over, so the reset fails typed and the open keeps refusing.
    #[test]
    fn reset_cannot_replace_a_directory_and_fails_typed() {
        let state = tempfile::tempdir().unwrap();
        let (vault, uuid) = poisoned(state.path());
        let file = state_file_path(state.path(), uuid);
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();

        let err =
            reset_sync_state_and_open_with_password_in(state.path(), vault.path(), &password())
                .unwrap_err();
        assert!(
            matches!(err, FfiVaultError::SyncFailed { .. }),
            "got {err:?}"
        );
        assert!(file.is_dir());
    }

    #[test]
    fn a_wrong_password_leaves_the_state_file_alone() {
        let state = tempfile::tempdir().unwrap();
        let (vault, uuid) = poisoned(state.path());
        let wrong = [password(), password()].concat();

        let err = reset_sync_state_and_open_with_password_in(state.path(), vault.path(), &wrong)
            .unwrap_err();
        assert!(
            matches!(err, FfiVaultError::WrongPasswordOrCorrupt),
            "got {err:?}"
        );
        assert_poisoned_baseline_kept(state.path(), vault.path(), uuid);
    }

    #[test]
    fn a_held_lockfile_leaves_the_state_file_alone() {
        let state = tempfile::tempdir().unwrap();
        let (vault, uuid) = poisoned(state.path());
        let _held = LockfileGuard::acquire(state.path(), uuid).unwrap();

        let err =
            reset_sync_state_and_open_with_password_in(state.path(), vault.path(), &password())
                .unwrap_err();
        assert!(matches!(err, FfiVaultError::SyncInProgress), "got {err:?}");
        assert_poisoned_baseline_kept(state.path(), vault.path(), uuid);
    }

    /// The failed reset left the poisoned baseline in place: the file now
    /// always exists, so only the open check can tell the two apart.
    fn assert_poisoned_baseline_kept(state_dir: &Path, dir: &Path, uuid: [u8; 16]) {
        assert!(state_file_path(state_dir, uuid).exists());
        let pw = SecretBytes::new(password());
        let open = open_vault(dir, Unlocker::Password(&pw), None).unwrap();
        assert!(matches!(
            enforce_rollback_resistance_in(state_dir, &open),
            Err(FfiVaultError::RollbackDetected)
        ));
    }
}
