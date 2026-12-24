use super::*;
use crate::path_auth::{canonicalize_for_auth, MatchMode, PathPurpose};
use secretary_ffi_bridge::{FfiVaultError, OpenVaultOutput};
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
/// until its own finish releases it. #989: the refusal says so, since the
/// vault is locked and `AlreadyUnlocked` would be false.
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
            Err(AppError::RepairFinishing)
        ));
        assert!(matches!(
            session.begin_repair(),
            Err(AppError::RepairFinishing)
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
        Err(AppError::RepairFinishing)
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
