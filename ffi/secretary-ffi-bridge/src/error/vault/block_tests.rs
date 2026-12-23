//! Behavior-pinning tests for the block-, share-, trash/restore- and
//! repair-surface variants of [`super::FfiVaultError`] (B.4b onwards) and
//! their `From<secretary_core::vault::VaultError>` routing. Split out of the
//! sibling `tests` module (#729) to keep both files under the 500-LOC
//! threshold; see that module's docs for why these tripwires exist.

use super::*;
use crate::error::detail;
use secretary_core::vault::VaultError;

// =============================================================================
// FfiVaultError::BlockNotFound — new in B.4b (block lookup failure variant)
// =============================================================================

#[test]
fn vault_error_block_not_found_display_pins_uuid_hex() {
    // Tripwire: the BlockNotFound variant's Display string must contain
    // the uuid_hex verbatim. A future refactor that strips it (e.g.
    // changes to a generic "block not found" message without the UUID)
    // would degrade the foreign caller's debugging affordance and must
    // be a deliberate decision rather than a silent regression.
    let ffi = FfiVaultError::BlockNotFound {
        uuid_hex: detail::literal("112233445566778899aabbccddeeff00"),
    };
    let rendered = format!("{ffi}");
    assert!(
        rendered.contains("block not found"),
        "Display did not contain the BlockNotFound text: {rendered}",
    );
    assert!(
        rendered.contains("112233445566778899aabbccddeeff00"),
        "Display did not include uuid_hex: {rendered}",
    );
}

#[test]
fn vault_error_block_not_found_carries_uuid_hex_field() {
    // Pin the field name + accessibility. The foreign callers
    // (PyO3 + uniffi) destructure this variant to surface uuid_hex
    // as a typed exception attribute; renaming the field would break
    // both binding-flavor crates without a compile error if they
    // stop using exhaustive `match`.
    let ffi = FfiVaultError::BlockNotFound {
        uuid_hex: detail::literal("deadbeef"),
    };
    let FfiVaultError::BlockNotFound { uuid_hex } = ffi else {
        panic!("expected BlockNotFound variant");
    };
    assert_eq!(uuid_hex.as_str(), "deadbeef");
}

// =============================================================================
// FfiVaultError::{NotAuthor, RecipientAlreadyPresent, MissingRecipientCard,
//                 CardDecodeFailure} — new in B.4d (share_block error surface)
// =============================================================================

#[test]
fn vault_error_not_author_display_pins_string() {
    let e = FfiVaultError::NotAuthor {
        expected_fingerprint_hex: detail::literal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        got_fingerprint_hex: detail::literal("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    };
    assert_eq!(e.to_string(), "only the block author can share this block");
}

#[test]
fn vault_error_not_author_from_core_preserves_fingerprints_as_hex() {
    let core_err = VaultError::NotAuthor {
        expected: [0xaa; 16],
        got: [0xbb; 16],
    };
    let ffi: FfiVaultError = core_err.into();
    match ffi {
        FfiVaultError::NotAuthor {
            expected_fingerprint_hex,
            got_fingerprint_hex,
        } => {
            assert_eq!(expected_fingerprint_hex.as_str(), "aa".repeat(16));
            assert_eq!(got_fingerprint_hex.as_str(), "bb".repeat(16));
        }
        other => panic!("expected NotAuthor, got {other:?}"),
    }
}

#[test]
fn vault_error_recipient_already_present_display_pins_string() {
    let e = FfiVaultError::RecipientAlreadyPresent;
    assert_eq!(
        e.to_string(),
        "recipient is already present in the block's recipient set",
    );
}

#[test]
fn vault_error_recipient_already_present_from_core_preserves_variant() {
    let ffi: FfiVaultError = VaultError::RecipientAlreadyPresent.into();
    assert!(matches!(ffi, FfiVaultError::RecipientAlreadyPresent));
}

#[test]
fn vault_error_recipient_not_present_from_core_preserves_variant() {
    let ffi: FfiVaultError = VaultError::RecipientNotPresent.into();
    assert!(matches!(ffi, FfiVaultError::RecipientNotPresent));
}

#[test]
fn vault_error_cannot_revoke_owner_from_core_preserves_variant() {
    let ffi: FfiVaultError = VaultError::CannotRevokeOwner.into();
    assert!(matches!(ffi, FfiVaultError::CannotRevokeOwner));
}

#[test]
fn vault_error_missing_recipient_card_display_pins_hex() {
    let e = FfiVaultError::MissingRecipientCard {
        recipient_fingerprint_hex: detail::literal("cccccccccccccccccccccccccccccccc"),
    };
    let rendered = e.to_string();
    assert!(
        rendered.contains("missing contact card for recipient"),
        "Display did not contain the MissingRecipientCard text: {rendered}",
    );
    assert!(
        rendered.contains(&"cc".repeat(16)),
        "Display did not include recipient_fingerprint_hex: {rendered}",
    );
}

#[test]
fn vault_error_missing_recipient_card_from_core_preserves_fingerprint_as_hex() {
    let ffi: FfiVaultError = VaultError::MissingRecipientCard {
        fingerprint: [0xcc; 16],
    }
    .into();
    match ffi {
        FfiVaultError::MissingRecipientCard {
            recipient_fingerprint_hex,
        } => assert_eq!(recipient_fingerprint_hex.as_str(), "cc".repeat(16)),
        other => panic!("expected MissingRecipientCard, got {other:?}"),
    }
}

#[test]
fn vault_error_card_decode_failure_display_pins_string() {
    // CardDecodeFailure is bridge-internal; never reachable through
    // From<core::VaultError>. Pin Display + field accessibility only.
    let e = FfiVaultError::CardDecodeFailure {
        detail: detail::literal("malformed CBOR"),
    };
    assert_eq!(
        e.to_string(),
        "failed to decode contact card: malformed CBOR"
    );
}

#[test]
fn from_core_block_uuid_already_live_routes_to_block_uuid_already_live() {
    let core_err = VaultError::BlockUuidAlreadyLive {
        block_uuid: [0xaa; 16],
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::BlockUuidAlreadyLive { detail } = ffi else {
        panic!("expected BlockUuidAlreadyLive");
    };
    assert!(detail.as_str().contains("aa"));
}

#[test]
fn from_core_block_not_in_trash_routes_to_block_not_in_trash() {
    let core_err = VaultError::BlockNotInTrash {
        block_uuid: [0xbb; 16],
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::BlockNotInTrash { detail } = ffi else {
        panic!("expected BlockNotInTrash");
    };
    assert!(detail.as_str().contains("bb"));
}

#[test]
fn from_core_block_purged_routes_to_block_purged() {
    let core_err = VaultError::BlockPurged {
        block_uuid: [7; 16],
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::BlockPurged { detail } = ffi else {
        panic!("expected BlockPurged, got {ffi:?}");
    };
    assert!(detail.as_str().contains("07"));
}

#[test]
fn block_purged_display_format() {
    let e = FfiVaultError::BlockPurged {
        detail: detail::literal("[7, 7, 7]"),
    };
    assert_eq!(
        e.to_string(),
        "block has been purged and cannot be restored: [7, 7, 7]"
    );
}

#[test]
fn from_core_restore_verification_failed_folds_to_corrupt_vault() {
    let core_err = VaultError::RestoreVerificationFailed {
        block_uuid: [0xcc; 16],
        detail: "sig mismatch".into(),
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::CorruptVault { detail } = ffi else {
        panic!("expected CorruptVault");
    };
    assert!(detail.as_str().contains("sig mismatch"));
    assert!(detail.as_str().contains("verification"));
    // #480: the fold renders core's own Display, whose `{block_uuid:?}` is
    // a Debug byte array — pin the shape so a drift back to the pre-#480
    // hand-rolled hex rendering is caught, not silently shipped.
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
fn block_uuid_already_live_display_format() {
    let e = FfiVaultError::BlockUuidAlreadyLive {
        detail: detail::literal("[1, 2, 3]"),
    };
    assert_eq!(
        e.to_string(),
        "block is currently live and trashed: [1, 2, 3]"
    );
}

#[test]
fn block_not_in_trash_display_format() {
    let e = FfiVaultError::BlockNotInTrash {
        detail: detail::literal("[4, 5, 6]"),
    };
    assert_eq!(e.to_string(), "block is not in trash: [4, 5, 6]");
}

#[test]
fn from_core_vault_error_restore_target_missing_maps_to_corrupt_vault() {
    // #205: restore_block's signed-timestamp file is absent — a
    // signed-data ↔ on-disk-bytes integrity failure, folded to
    // CorruptVault like RestoreVerificationFailed (no dedicated FFI variant).
    let core_err = VaultError::RestoreTargetMissing {
        block_uuid: [0x11; 16],
        expected_tombstoned_at_ms: 1_714_060_900_000,
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::CorruptVault { detail } = ffi else {
        panic!("expected CorruptVault, got {ffi:?}");
    };
    // #480: content, not just shape — the fold renders core's own Display
    // (`{block_uuid:?}` Debug byte array + the signed timestamp), and a
    // type-only assertion here is the exact #475 anti-pattern.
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

// =============================================================================
// FfiVaultError::{VaultNeedsRepair, RepairRejected} — new in #374 (repair_vault
// FFI projection). Promoted OUT of the CorruptVault fold: #350's
// BlockFingerprintMismatch / RepairRejected are actionable "offer Repair"
// signals, not unconditional data corruption. BlockFileMissing stays folded
// to CorruptVault (repair cannot invent missing bytes) — see
// `from_core_vault_error_block_file_missing_still_maps_to_corrupt_vault` below.
// =============================================================================

#[test]
fn from_core_block_fingerprint_mismatch_routes_to_vault_needs_repair() {
    let core_err = VaultError::BlockFingerprintMismatch {
        block_uuid: [0xAB; 16],
        expected: [0x02; 32],
        got: [0x03; 32],
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::VaultNeedsRepair { block_uuid_hex } = ffi else {
        panic!("expected VaultNeedsRepair, got {ffi:?}");
    };
    assert_eq!(
        block_uuid_hex.as_str(),
        secretary_core::vault::format_uuid_hyphenated(&[0xAB; 16])
    );
}

#[test]
fn vault_needs_repair_display_pins_block_uuid_hex() {
    let e = FfiVaultError::VaultNeedsRepair {
        block_uuid_hex: detail::literal("11223344-5566-7788-99aa-bbccddeeff00"),
    };
    let rendered = e.to_string();
    assert!(rendered.contains("vault needs repair"), "got: {rendered}");
    assert!(
        rendered.contains("11223344-5566-7788-99aa-bbccddeeff00"),
        "got: {rendered}"
    );
}

#[test]
fn from_core_repair_rejected_routes_to_repair_rejected() {
    let core_err = VaultError::RepairRejected {
        block_uuid: [0xCD; 16],
        detail: "clock relation Concurrent".to_string(),
    };
    let ffi: FfiVaultError = core_err.into();
    let FfiVaultError::RepairRejected {
        block_uuid_hex,
        detail,
    } = ffi
    else {
        panic!("expected RepairRejected, got {ffi:?}");
    };
    assert_eq!(
        block_uuid_hex.as_str(),
        secretary_core::vault::format_uuid_hyphenated(&[0xCD; 16])
    );
    assert_eq!(detail.as_str(), "clock relation Concurrent");
}

#[test]
fn repair_rejected_display_pins_block_uuid_hex_and_detail() {
    let e = FfiVaultError::RepairRejected {
        block_uuid_hex: detail::literal("11223344-5566-7788-99aa-bbccddeeff00"),
        detail: detail::literal("clock relation Concurrent"),
    };
    let rendered = e.to_string();
    assert!(rendered.contains("repair rejected"), "got: {rendered}");
    assert!(
        rendered.contains("11223344-5566-7788-99aa-bbccddeeff00"),
        "got: {rendered}"
    );
    assert!(
        rendered.contains("clock relation Concurrent"),
        "got: {rendered}"
    );
}

#[test]
fn from_core_vault_error_block_file_missing_still_maps_to_corrupt_vault() {
    // #350: NOT repairable (repair_vault cannot invent missing bytes), so
    // this stays folded to CorruptVault — the inverse routing decision
    // from BlockFingerprintMismatch / RepairRejected above.
    let core_err = VaultError::BlockFileMissing {
        block_uuid: [0xEE; 16],
    };
    let ffi: FfiVaultError = core_err.into();
    assert!(
        matches!(ffi, FfiVaultError::CorruptVault { .. }),
        "got {ffi:?}"
    );
}
