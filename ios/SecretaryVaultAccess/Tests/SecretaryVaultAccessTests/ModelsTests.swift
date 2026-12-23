import CryptoKit
import XCTest
@testable import SecretaryVaultAccess

final class ModelsTests: XCTestCase {
    func testAutoHideIntervalIsPositive() {
        XCTAssertGreaterThan(RevealPolicy.autoHideSeconds, 0)
    }

    func testBlockSummaryUuidHexIsLowercaseNoDashes() {
        let s = BlockSummary(
            uuid: [0x00, 0x11, 0xab, 0xcd] + Array(repeating: 0xff, count: 12),
            name: "Logins", createdAtMs: 1, lastModMs: 2)
        XCTAssertEqual(s.uuidHex, "0011abcd" + String(repeating: "ff", count: 12))
    }

    /// #822: uniffi does not expose the settings-block UUID, so the app carries it
    /// as a constant. Pin it to the bridge's derivation (first 16 bytes of
    /// SHA-256 of the block name), or a typo would silently disable the filter.
    func testAppSettingsBlockUuidHexMatchesTheBridgeDerivation() {
        let digest = SHA256.hash(data: Data("__secretary_app_settings__".utf8))
        let derived = digest.prefix(16).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(BlockSummary.appSettingsBlockUuidHex, derived)
        let block = BlockSummary(uuid: Array(digest.prefix(16)), name: "x", createdAtMs: 0, lastModMs: 0)
        XCTAssertTrue(block.isAppSettingsBlock)
        XCTAssertFalse(BlockSummary(uuid: [7], name: "__secretary_app_settings__",
                                    createdAtMs: 0, lastModMs: 0).isAppSettingsBlock)
    }

    func testRecordViewUuidHexAndFieldKinds() throws {
        let field = FieldView(name: "password", kind: .text) { .text("hunter2") }
        let rec = RecordView(
            uuid: Array(repeating: 0x01, count: 16),
            type: "login", tags: ["work"], fields: [field])
        XCTAssertEqual(rec.uuidHex, String(repeating: "01", count: 16))
        XCTAssertEqual(rec.fields.first?.kind, .text)
        XCTAssertEqual(try rec.fields.first?.reveal(), .text("hunter2"))
    }

    func testRevealedValueEquatable() {
        XCTAssertEqual(RevealedValue.bytes([1, 2, 3]), .bytes([1, 2, 3]))
        XCTAssertNotEqual(RevealedValue.text("a"), .text("b"))
        XCTAssertNotEqual(RevealedValue.text("a"), .bytes([0x61]))
    }
}
