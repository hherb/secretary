//! `VaultError` Display pins, moved verbatim out of `vault/mod.rs`'s
//! inline `mod tests` (#813) to bring that file under 500 lines.

use super::*;

#[test]
fn block_fingerprint_mismatch_display_is_stable() {
    let err = VaultError::BlockFingerprintMismatch {
        block_uuid: [0x01; 16],
        expected: [0x02; 32],
        got: [0x03; 32],
    };
    let s = format!("{err}");
    // Tag the substrings we want long-term consumers (logs, CLIs) to
    // be able to grep for. Avoid pinning the exact concatenation so
    // a future cosmetic tweak of the message body does not turn
    // into a breaking API change.
    assert!(s.contains("fingerprint mismatch"));
    assert!(s.contains("01"));
    assert!(s.contains("02"));
    assert!(s.contains("03"));
}

/// Pins the Display shape of `BlockFileMissing` (#350): the message
/// must carry the failing block's UUID so operators can identify
/// the missing file from a log line alone (#88).
#[test]
fn block_file_missing_display_is_stable() {
    let err = VaultError::BlockFileMissing {
        block_uuid: [0xAB; 16],
    };
    let msg = err.to_string();
    assert!(msg.contains("file missing"), "got: {msg}");
    assert!(msg.contains("ab"), "uuid hex must appear: {msg}");
}

/// Pins the Display shape of `RepairRejected` (#350): uuid + the
/// gate-failure detail must both surface.
#[test]
fn repair_rejected_display_is_stable() {
    let err = VaultError::RepairRejected {
        block_uuid: [0xCD; 16],
        detail: "clock relation Concurrent".to_string(),
    };
    let msg = err.to_string();
    assert!(msg.contains("repair rejected"), "got: {msg}");
    assert!(msg.contains("cd"), "uuid hex must appear: {msg}");
    assert!(msg.contains("Concurrent"), "detail must appear: {msg}");
}
