import XCTest
@testable import SecretaryKit
import SecretaryVaultAccess

/// Covers the three device-secret arms added to `mapVaultAccessError` (#284
/// review). `WrongDeviceSecretOrCorrupt` / `DeviceSlotNotFound` must fold into
/// the SAME anti-oracle case; `DeviceUuidMismatch` must surface distinctly as
/// `.corruptVault` since it is a tamper/relabel signal, not a credential issue.
final class VaultErrorMappingDeviceTests: XCTestCase {
    func testWrongDeviceSecretOrCorruptMapsToWrongDeviceSecretOrCorrupt() {
        let mapped = mapVaultAccessError(.WrongDeviceSecretOrCorrupt)
        XCTAssertEqual(mapped, .wrongDeviceSecretOrCorrupt)
    }

    func testDeviceSlotNotFoundFoldsIntoWrongDeviceSecretOrCorrupt() {
        let mapped = mapVaultAccessError(.DeviceSlotNotFound)
        XCTAssertEqual(mapped, .wrongDeviceSecretOrCorrupt)
    }

    func testDeviceUuidMismatchMapsToCorruptVaultWithDetail() {
        let mapped = mapVaultAccessError(.DeviceUuidMismatch(detail: "x"))
        XCTAssertEqual(mapped, .corruptVault("x"))
    }

    func testVaultChangedOnDiskMapsToVaultChangedOnDisk() {
        XCTAssertEqual(mapVaultAccessError(.VaultChangedOnDisk), .vaultChangedOnDisk)
    }

    // #746: a refused rollback must stay typed so the unlock screen can offer
    // the user-confirmed reset, NOT slide into `.other` or `.corruptVault`.
    func testRollbackDetectedMapsToRollbackDetected() {
        XCTAssertEqual(mapVaultAccessError(.RollbackDetected), .rollbackDetected)
    }

    // #753: an unusable baseline must stay typed for the same reason.
    func testUnusableSyncStateMapsToSyncStateUnusable() {
        XCTAssertEqual(mapVaultAccessError(.SyncStateCorrupt(detail: "x")), .syncStateUnusable("x"))
        XCTAssertEqual(mapVaultAccessError(.SyncStateVaultMismatch),
                       .syncStateUnusable("for another vault"))
    }

    // #755: the reset can be refused by a held sync lock or a failed state
    // write. Both must stay typed rather than fold into the generic `.other`.
    func testSyncInProgressMapsToSyncInProgress() {
        XCTAssertEqual(mapVaultAccessError(.SyncInProgress), .syncInProgress)
    }

    // The payload is `diagnosticDetail`'s gated rendering, like `.other`'s, so
    // the raw Rust detail is not carried.
    func testSyncFailedMapsToSyncFailedWithGatedDetail() {
        let sentinel = "s3cr3t-sentinel-755"
        guard case .syncFailed(let detail) = mapVaultAccessError(.SyncFailed(detail: sentinel)) else {
            return XCTFail("expected .syncFailed")
        }
        XCTAssertFalse(detail.contains(sentinel), detail)
        XCTAssertTrue(detail.contains("<undisclosed "), detail)
    }

    // #374: the open path promotes crash residue out of CorruptVault into
    // these two dedicated arms. With no repair UI on iOS they must map back to
    // `.corruptVault` (pre-#374 classification), NOT slide into `.other`.
    func testVaultNeedsRepairMapsToCorruptVault() {
        let mapped = mapVaultAccessError(.VaultNeedsRepair(blockUuidHex: "11223344-5566-7788-99aa-bbccddeeff00"))
        guard case .corruptVault(let detail) = mapped else {
            return XCTFail("expected .corruptVault, got \(mapped)")
        }
        XCTAssertTrue(detail.contains("11223344"))
    }

    func testRepairRejectedMapsToCorruptVaultWithDetail() {
        let mapped = mapVaultAccessError(
            .RepairRejected(blockUuidHex: "11223344-5566-7788-99aa-bbccddeeff00", detail: "clock Concurrent"))
        guard case .corruptVault(let detail) = mapped else {
            return XCTFail("expected .corruptVault, got \(mapped)")
        }
        XCTAssertTrue(detail.contains("clock Concurrent"))
    }

    // #412 Trash browser: a block that left trash (restored or purged) between
    // the caller listing it and acting on it must fold into `.blockNotFound`
    // (same "refresh the list" user action), NOT slide into `.other`.
    func testBlockNotInTrashMapsToBlockNotFoundWithDetail() {
        let mapped = mapVaultAccessError(.BlockNotInTrash(detail: "gone"))
        XCTAssertEqual(mapped, .blockNotFound("gone"))
    }

    func testBlockPurgedMapsToBlockNotFoundWithDetail() {
        let mapped = mapVaultAccessError(.BlockPurged(detail: "purged"))
        XCTAssertEqual(mapped, .blockNotFound("purged"))
    }
}
