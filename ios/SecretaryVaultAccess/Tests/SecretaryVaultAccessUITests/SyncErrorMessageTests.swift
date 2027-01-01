import XCTest
@testable import SecretaryVaultAccessUI
import SecretaryVaultAccess

final class SyncErrorMessageTests: XCTestCase {
    // The browse Sync section and the conflict sheet used to render
    // `String(describing:)`, i.e. `reauthFailed("cancelled")` (#101 review, T7).
    func testReauthFailedUsesFixedCopy() {
        XCTAssertEqual(syncErrorMessage(.reauthFailed("cancelled")), "Sync wasn’t authorized.")
    }

    func testCarriedDiagnosticIsNeverInterpolated() {
        let sentinel = "diag_sentinel_\(UUID().uuidString)"
        let carrying: [VaultSyncError] = [
            .stateCorrupt(sentinel), .invalidArgument(sentinel), .failed(sentinel),
            .reauthFailed(sentinel),
        ]
        for e in carrying {
            XCTAssertFalse(syncErrorMessage(e).contains(sentinel), "case \(e) leaked its payload")
        }
    }

    // #753: nothing rebuilds the record by itself, so the copy must name the way out.
    func testADamagedSyncRecordNamesThePasswordUnlockThatResetsIt() {
        for e in [VaultSyncError.stateCorrupt("x"), .stateVaultMismatch] {
            XCTAssertTrue(syncErrorMessage(e).contains("unlock it with your master password"), "\(e)")
        }
    }

    func testFoldedCaseKeepsTheDamagePossibilityVisible() {
        XCTAssertTrue(syncErrorMessage(.wrongPasswordOrCorrupt).contains("damaged"))
    }

    // A missing conflict-copy block file is retryable (#781), so the copy must
    // say to wait, not report a bare failure.
    func testBlockCopyUnavailableSaysToWaitForFiles() {
        let message = syncErrorMessage(.blockCopyUnavailable)
        XCTAssertNotEqual(message, syncErrorMessage(.failed("x")))
        XCTAssertTrue(message.contains("still syncing"))
    }
}
