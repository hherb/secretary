use super::*;

/// Random throwaway password bytes for gate-rejection tests where the
/// password is never reached (the approval gate rejects first). Every byte
/// is drawn from `OsRng` via `array::from_fn` so there is no hard-coded
/// array literal in the function at all: the `let mut pw = [0u8; 16];`
/// buffer form leaves a `[0u8; 16]` literal that CodeQL's "hard-coded
/// cryptographic value" query taints as a password source (its dataflow
/// does not model that `fill_bytes` overwrites the buffer).
fn any_password() -> [u8; 16] {
    use rand_core::{OsRng, RngCore};
    let mut rng = OsRng;
    std::array::from_fn(|_| rng.next_u32() as u8)
}

/// A full, `decode`-valid `vault.toml` carrying the given `vault_uuid`.
/// `read_vault_uuid_from_toml` now delegates to
/// `secretary_core::unlock::vault_toml::decode`, which validates the whole
/// file, so a single-field fixture is no longer sufficient. The non-uuid
/// fields mirror the golden reference vault (`core/tests/data`).
fn valid_vault_toml(vault_uuid: &[u8; 16]) -> String {
    let hyphenated = secretary_core::vault::format_uuid_hyphenated(vault_uuid);
    format!(
        "format_version = 1\n\
         suite_id = 1\n\
         vault_uuid = \"{hyphenated}\"\n\
         created_at_ms = 2000000000000\n\
         \n\
         [kdf]\n\
         algorithm = \"argon2id\"\n\
         version = \"1.3\"\n\
         memory_kib = 8192\n\
         iterations = 1\n\
         parallelism = 1\n\
         salt_b64 = \"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\"\n"
    )
}

#[test]
fn reads_vault_uuid_from_toml() {
    use rand_core::{OsRng, RngCore};

    let temp = tempfile::tempdir().unwrap();
    // Generate the vault_uuid at runtime rather than hardcoding a 16-byte
    // literal: CodeQL flags fixed byte arrays as "hardcoded cryptographic
    // value" even though a vault_uuid is a plain identifier, not key
    // material. Formatting the random bytes with core's canonical formatter
    // and asserting `read_vault_uuid_from_toml` (via core's `decode`)
    // round-trips back to the same bytes exercises the parser against any
    // UUID, not just one fixture.
    let mut uuid = [0u8; 16];
    OsRng.fill_bytes(&mut uuid);
    std::fs::write(temp.path().join("vault.toml"), valid_vault_toml(&uuid)).unwrap();
    let got = read_vault_uuid_from_toml(temp.path()).unwrap();
    assert_eq!(got, uuid);
}

#[test]
fn missing_vault_uuid_field_errors() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("vault.toml"), b"[kdf]\n").unwrap();
    assert!(read_vault_uuid_from_toml(temp.path()).is_err());
}

#[test]
fn unapproved_folder_is_rejected_before_validation() {
    // Mirrors `unlock.rs::unapproved_folder_is_rejected_before_validation`:
    // the #353 approval gate must reject before `validate_vault_path` (and
    // therefore before any bridge/session call) ever runs.
    let temp = tempfile::tempdir().expect("tempdir");
    let state = std::sync::Mutex::new(VaultSession::new(std::env::temp_dir()));
    let err = repair_vault_impl(
        &state,
        temp.path().to_str().unwrap(),
        &any_password(),
        vec![],
    )
    .expect_err("unapproved");
    assert!(
        matches!(err, AppError::PathNotApproved { .. }),
        "got {err:?}"
    );
}

#[test]
fn preview_unapproved_folder_is_rejected_before_validation() {
    // Same #353 gate discipline as `repair_vault_impl` / `unlock`, exercised
    // against `preview_repair_impl`.
    let temp = tempfile::tempdir().expect("tempdir");
    let state = std::sync::Mutex::new(VaultSession::new(std::env::temp_dir()));
    let err = preview_repair_impl(&state, temp.path().to_str().unwrap(), &any_password())
        .expect_err("unapproved");
    assert!(
        matches!(err, AppError::PathNotApproved { .. }),
        "got {err:?}"
    );
}

#[test]
fn preview_approved_folder_passes_the_gate_and_reaches_validation() {
    use crate::path_auth::canonicalize_for_auth;
    // An empty temp dir is approved but is not a vault: passing the gate
    // means we reach validate_vault_path, which returns VaultPathNotAVault
    // (proving preview never even calls the bridge on a non-vault folder).
    let temp = tempfile::tempdir().expect("tempdir");
    let state = std::sync::Mutex::new(VaultSession::new(std::env::temp_dir()));
    state.lock().unwrap().approve_path(
        PathPurpose::VaultFolder,
        canonicalize_for_auth(temp.path()).unwrap(),
    );
    let err = preview_repair_impl(&state, temp.path().to_str().unwrap(), &any_password())
        .expect_err("not a vault");
    assert!(
        matches!(err, AppError::VaultPathNotAVault { .. }),
        "got {err:?}"
    );
}

/// An approved folder with a `decode`-valid `vault.toml` and a stub
/// identity bundle, so repair passes path validation and the
/// `vault_uuid` read and reaches its bridge call.
fn approved_stub_vault(state: &Mutex<VaultSession>) -> tempfile::TempDir {
    use rand_core::{OsRng, RngCore};
    let temp = tempfile::tempdir().expect("tempdir");
    let mut uuid = [0u8; 16];
    OsRng.fill_bytes(&mut uuid);
    std::fs::write(temp.path().join("vault.toml"), valid_vault_toml(&uuid)).unwrap();
    std::fs::write(temp.path().join("identity.bundle.enc"), b"stub").unwrap();
    approve_folder(state, temp.path());
    temp
}

/// Approve `path` as a picked vault folder (#353); `lock()` clears it.
fn approve_folder(state: &Mutex<VaultSession>, path: &std::path::Path) {
    state.lock().unwrap().approve_path(
        PathPurpose::VaultFolder,
        crate::path_auth::canonicalize_for_auth(path).unwrap(),
    );
}

/// #852: a repair started while an unlock's KDF is in flight is refused
/// up front, before it spends its own Argon2id.
#[test]
fn repair_is_refused_while_an_unlock_is_in_flight() {
    let data_dir = tempfile::tempdir().unwrap();
    let state = Mutex::new(VaultSession::new(data_dir.path().to_path_buf()));
    let vault = approved_stub_vault(&state);
    let _ticket = state.lock().unwrap().begin_unlock().unwrap();
    let err = repair_vault_impl(
        &state,
        vault.path().to_str().unwrap(),
        &any_password(),
        vec![],
    )
    .expect_err("overlapping repair");
    assert!(matches!(err, AppError::AlreadyUnlocked), "got {err:?}");
}

/// #852: the KDF-bearing repair runs with the session mutex RELEASED,
/// holding the unlock slot (an overlapping unlock is refused), and a
/// failed repair frees the slot for the next attempt.
#[test]
fn repair_runs_without_the_session_mutex_and_holds_the_unlock_slot() {
    let data_dir = tempfile::tempdir().unwrap();
    let state = Mutex::new(VaultSession::new(data_dir.path().to_path_buf()));
    let vault = approved_stub_vault(&state);
    let folder = vault.path().to_str().unwrap();
    let err = repair_vault_core(&state, folder, vec![], |_, _, _| {
        assert!(
            state.try_lock().is_ok(),
            "session mutex must be free while the KDF runs"
        );
        let overlap =
            crate::commands::unlock::unlock_with_password_impl(&state, folder, &any_password())
                .expect_err("overlapping unlock");
        assert!(
            matches!(overlap, AppError::AlreadyUnlocked),
            "got {overlap:?}"
        );
        Err(FfiVaultError::WrongPasswordOrCorrupt)
    })
    .expect_err("repair failed");
    assert!(matches!(err, AppError::WrongPassword), "got {err:?}");
    let mut reached = false;
    let _ = repair_vault_core(&state, folder, vec![], |_, _, _| {
        reached = true;
        Err(FfiVaultError::WrongPasswordOrCorrupt)
    });
    assert!(reached, "a finished repair must not wedge the next one");
}

/// #852: a repair that exits before its bridge call (here: a bad
/// approval) releases the slot, so a retry fails the same way rather
/// than with `AlreadyUnlocked`.
#[test]
fn a_repair_early_exit_releases_the_unlock_slot() {
    let data_dir = tempfile::tempdir().unwrap();
    let state = Mutex::new(VaultSession::new(data_dir.path().to_path_buf()));
    let vault = approved_stub_vault(&state);
    for _ in 0..2 {
        let bad = ApprovedWideningArg {
            block_uuid_hex: "not-a-uuid".to_string(),
            file_fingerprint_hex: String::new(),
            committed_fingerprint_hex: String::new(),
            added_uuids_hex: vec![],
        };
        let err = repair_vault_core(
            &state,
            vault.path().to_str().unwrap(),
            vec![bad],
            |_, _, _| panic!("bridge must not be reached"),
        )
        .expect_err("bad approval");
        assert!(
            matches!(err, AppError::InvalidArgument { .. }),
            "got {err:?}"
        );
    }
}

/// #962: a `lock()` landing while the repair's bridge call runs cancels it,
/// but the slot stays reserved — a preview, unlock or repair started then
/// is refused — until the cancelled repair returns. #989: the refusal is
/// `RepairFinishing`, not `AlreadyUnlocked` (the vault is locked).
#[test]
fn lock_mid_repair_keeps_the_slot_until_the_repair_returns() {
    let data_dir = tempfile::tempdir().unwrap();
    let state = Mutex::new(VaultSession::new(data_dir.path().to_path_buf()));
    let vault = approved_stub_vault(&state);
    let folder = vault.path().to_str().unwrap();
    let err = repair_vault_core(&state, folder, vec![], |_, _, _| {
        state.lock().unwrap().lock();
        // lock() cleared the approvals; re-approve so only the slot refuses.
        approve_folder(&state, vault.path());
        let overlap = preview_repair_core(&state, folder, |_| {
            panic!("a preview must not overlap a cancelled repair")
        })
        .expect_err("overlapping preview");
        assert!(
            matches!(overlap, AppError::RepairFinishing),
            "got {overlap:?}"
        );
        let overlap =
            crate::commands::unlock::unlock_with_password_impl(&state, folder, &any_password())
                .expect_err("overlapping unlock");
        assert!(
            matches!(overlap, AppError::RepairFinishing),
            "got {overlap:?}"
        );
        let overlap = repair_vault_core(&state, folder, vec![], |_, _, _| {
            panic!("a repair must not overlap a cancelled repair")
        })
        .expect_err("overlapping repair");
        assert!(
            matches!(overlap, AppError::RepairFinishing),
            "got {overlap:?}"
        );
        Err(FfiVaultError::WrongPasswordOrCorrupt)
    })
    .expect_err("cancelled repair");
    assert!(matches!(err, AppError::NotUnlocked), "got {err:?}");
    state
        .lock()
        .unwrap()
        .begin_unlock()
        .expect("the returned repair must free the slot");
}

/// #852: the preview's KDF runs with the session mutex released, a repair
/// overlapping it is refused (it must not write what the preview reads),
/// and the finished preview frees the slot.
#[test]
fn preview_runs_without_the_session_mutex_and_excludes_a_repair() {
    let data_dir = tempfile::tempdir().unwrap();
    let state = Mutex::new(VaultSession::new(data_dir.path().to_path_buf()));
    let vault = approved_stub_vault(&state);
    let folder = vault.path().to_str().unwrap();
    let mut reached = false;
    let err = preview_repair_core(&state, folder, |_| {
        reached = true;
        assert!(
            state.try_lock().is_ok(),
            "session mutex must be free while the KDF runs"
        );
        let overlap = repair_vault_core(&state, folder, vec![], |_, _, _| {
            panic!("an overlapping repair must not reach the bridge")
        })
        .expect_err("overlapping repair");
        assert!(
            matches!(overlap, AppError::AlreadyUnlocked),
            "got {overlap:?}"
        );
        Err(FfiVaultError::WrongPasswordOrCorrupt)
    })
    .expect_err("preview failed");
    assert!(reached);
    assert!(matches!(err, AppError::WrongPassword), "got {err:?}");
    state
        .lock()
        .unwrap()
        .begin_unlock()
        .expect("a finished preview must free the slot");
}

#[test]
fn parse_hyphenated_uuid_round_trips_random_bytes() {
    use rand_core::{OsRng, RngCore};

    let mut uuid = [0u8; 16];
    OsRng.fill_bytes(&mut uuid);
    let hyphenated = secretary_core::vault::format_uuid_hyphenated(&uuid);
    let got = parse_hyphenated_uuid(&hyphenated).expect("valid hyphenated uuid");
    assert_eq!(got, uuid);
}

#[test]
fn parse_hyphenated_uuid_rejects_missing_hyphens() {
    // 36 plain hex-like chars (no hyphens) — the SAME length as a valid
    // hyphenated uuid, so this exercises the hyphen-position check
    // specifically (a 32-char input instead would fail the length
    // check first via `||` short-circuit and never reach the
    // hyphen-position disjuncts at all).
    let err = parse_hyphenated_uuid(&"ab".repeat(18)).expect_err("no hyphens");
    assert!(
        matches!(err, AppError::InvalidArgument { .. }),
        "got {err:?}"
    );
}

#[test]
fn parse_hyphenated_uuid_rejects_bad_hex_chars() {
    let err =
        parse_hyphenated_uuid("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz").expect_err("invalid hex");
    assert!(
        matches!(err, AppError::InvalidArgument { .. }),
        "got {err:?}"
    );
}

#[test]
fn parse_plain_hex_rejects_bad_hex_chars() {
    // A "zz" fingerprint must
    // fold to InvalidArgument, not panic or silently truncate.
    let err = parse_plain_hex::<32>("zz").expect_err("invalid hex");
    assert!(
        matches!(err, AppError::InvalidArgument { .. }),
        "got {err:?}"
    );
}

#[test]
fn parse_plain_hex_rejects_wrong_length() {
    // Valid hex, but far short of the 32 bytes a BLAKE3-256 fingerprint
    // requires.
    let err = parse_plain_hex::<32>("aabb").expect_err("wrong length");
    assert!(
        matches!(err, AppError::InvalidArgument { .. }),
        "got {err:?}"
    );
}

#[test]
fn parse_plain_hex_accepts_exact_length() {
    use rand_core::{OsRng, RngCore};

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let hex_str = hex::encode(bytes);
    let got = parse_plain_hex::<32>(&hex_str).expect("valid 32-byte hex");
    assert_eq!(got, bytes);
}

#[test]
fn convert_approval_rejects_bad_fingerprint() {
    use rand_core::{OsRng, RngCore};

    let mut block_uuid = [0u8; 16];
    OsRng.fill_bytes(&mut block_uuid);
    let arg = ApprovedWideningArg {
        block_uuid_hex: secretary_core::vault::format_uuid_hyphenated(&block_uuid),
        file_fingerprint_hex: "zz".to_string(),
        committed_fingerprint_hex: hex::encode([0u8; 32]),
        added_uuids_hex: vec![],
    };
    let err = convert_approval(arg).expect_err("bad fingerprint hex");
    assert!(
        matches!(err, AppError::InvalidArgument { .. }),
        "got {err:?}"
    );
}

#[test]
fn convert_approval_rejects_bad_committed_fingerprint() {
    use rand_core::{OsRng, RngCore};

    let mut block_uuid = [0u8; 16];
    let mut fingerprint = [0u8; 32];
    OsRng.fill_bytes(&mut block_uuid);
    OsRng.fill_bytes(&mut fingerprint);
    let arg = ApprovedWideningArg {
        block_uuid_hex: secretary_core::vault::format_uuid_hyphenated(&block_uuid),
        file_fingerprint_hex: hex::encode(fingerprint),
        committed_fingerprint_hex: "zz".to_string(),
        added_uuids_hex: vec![],
    };
    let err = convert_approval(arg).expect_err("bad committed fingerprint hex");
    assert!(
        matches!(err, AppError::InvalidArgument { .. }),
        "got {err:?}"
    );
}

#[test]
fn convert_approval_rejects_bad_added_recipient_uuid() {
    use rand_core::{OsRng, RngCore};

    let mut block_uuid = [0u8; 16];
    let mut fingerprint = [0u8; 32];
    OsRng.fill_bytes(&mut block_uuid);
    OsRng.fill_bytes(&mut fingerprint);
    let arg = ApprovedWideningArg {
        block_uuid_hex: secretary_core::vault::format_uuid_hyphenated(&block_uuid),
        file_fingerprint_hex: hex::encode(fingerprint),
        committed_fingerprint_hex: hex::encode(fingerprint),
        added_uuids_hex: vec!["not-a-uuid".to_string()],
    };
    let err = convert_approval(arg).expect_err("bad recipient uuid hex");
    assert!(
        matches!(err, AppError::InvalidArgument { .. }),
        "got {err:?}"
    );
}

#[test]
fn convert_approval_round_trips_valid_input() {
    use rand_core::{OsRng, RngCore};

    let mut block_uuid = [0u8; 16];
    let mut fingerprint = [0u8; 32];
    let mut committed_fingerprint = [0u8; 32];
    let mut recipient_uuid = [0u8; 16];
    OsRng.fill_bytes(&mut block_uuid);
    OsRng.fill_bytes(&mut fingerprint);
    OsRng.fill_bytes(&mut committed_fingerprint);
    OsRng.fill_bytes(&mut recipient_uuid);
    let arg = ApprovedWideningArg {
        block_uuid_hex: secretary_core::vault::format_uuid_hyphenated(&block_uuid),
        file_fingerprint_hex: hex::encode(fingerprint),
        committed_fingerprint_hex: hex::encode(committed_fingerprint),
        added_uuids_hex: vec![secretary_core::vault::format_uuid_hyphenated(
            &recipient_uuid,
        )],
    };
    let approved = convert_approval(arg).expect("valid approval");
    assert_eq!(approved.block_uuid, block_uuid);
    assert_eq!(approved.file_fingerprint, fingerprint);
    assert_eq!(approved.committed_fingerprint, committed_fingerprint);
    assert_eq!(approved.added_recipients, vec![recipient_uuid]);
}
