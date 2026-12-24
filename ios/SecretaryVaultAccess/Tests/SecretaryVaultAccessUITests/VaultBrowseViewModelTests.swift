import XCTest
import SecretaryVaultAccess
import SecretaryVaultAccessTesting
@testable import SecretaryVaultAccessUI

@MainActor
final class VaultBrowseViewModelTests: XCTestCase {
    private func makeSession(revealCounter: @escaping @Sendable () -> Void)
        -> (FakeVaultSession, BlockSummary, RecordView) {
        let block = BlockSummary(uuid: [7], name: "Logins", createdAtMs: 1, lastModMs: 2)
        let field = FieldView(name: "password", kind: .text) {
            revealCounter(); return .text("s3cret")
        }
        let rec = RecordView(uuid: Array(repeating: 2, count: 16),
                             type: "login", tags: [], fields: [field])
        let session = FakeVaultSession(vaultUuidHex: "ab",
                                       blocks: [block],
                                       recordsByBlock: [[7]: [rec]])
        return (session, block, rec)
    }

    func testLoadBlocksThenSelectReadsRecordsWithoutRevealing() async throws {
        let reveals = CallCounter()
        let (session, block, _) = makeSession { reveals.increment() }
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        XCTAssertEqual(vm.blocks, [block])
        await vm.selectBlock(block)
        XCTAssertEqual(vm.records?.count, 1)
        XCTAssertEqual(session.readCount, 1)
        XCTAssertEqual(reveals.count, 0, "reading a block must not reveal any field")
    }

    /// #822: the app's settings block is internal state, not a user block. It is
    /// matched by UUID, so a user block that merely carries the reserved name stays.
    func testLoadBlocksHidesTheAppSettingsBlockByUuidNotName() async throws {
        let settingsUuid = stride(from: 0, to: 32, by: 2).map { i -> UInt8 in
            let hex = BlockSummary.appSettingsBlockUuidHex
            let start = hex.index(hex.startIndex, offsetBy: i)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        }
        let logins = BlockSummary(uuid: [7], name: "Logins", createdAtMs: 1, lastModMs: 2)
        let settings = BlockSummary(uuid: settingsUuid, name: "__secretary_app_settings__",
                                    createdAtMs: 1, lastModMs: 2)
        let lookalike = BlockSummary(uuid: [8], name: "__secretary_app_settings__",
                                     createdAtMs: 1, lastModMs: 2)
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [logins, settings, lookalike],
                                       recordsByBlock: [:])
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        XCTAssertEqual(vm.blocks, [logins, lookalike])
    }

    func testRevealStoresValueThenHideDropsIt() async throws {
        let reveals = CallCounter()
        let (session, block, rec) = makeSession { reveals.increment() }
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks(); await vm.selectBlock(block)
        let field = try XCTUnwrap(vm.records?.first?.fields.first)

        await vm.reveal(record: rec, field: field)
        XCTAssertEqual(reveals.count, 1)
        XCTAssertEqual(vm.revealedValue(recordUuidHex: rec.uuidHex, fieldName: "password"), .text("s3cret"))

        vm.hide(recordUuidHex: rec.uuidHex, fieldName: "password")
        XCTAssertNil(vm.revealedValue(recordUuidHex: rec.uuidHex, fieldName: "password"))
    }

    func testLockClearsRevealedAndWipesSession() async throws {
        let (session, block, rec) = makeSession {}
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks(); await vm.selectBlock(block)
        let field = try XCTUnwrap(vm.records?.first?.fields.first)
        await vm.reveal(record: rec, field: field)

        await vm.lock().value
        XCTAssertNil(vm.revealedValue(recordUuidHex: rec.uuidHex, fieldName: "password"))
        XCTAssertEqual(session.wipeCount, 1)
    }

    func testHideAllClearsRevealedWithoutWipingSession() async throws {
        let (session, block, rec) = makeSession {}
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks(); await vm.selectBlock(block)
        let field = try XCTUnwrap(vm.records?.first?.fields.first)
        await vm.reveal(record: rec, field: field)
        XCTAssertNotNil(vm.revealedValue(recordUuidHex: rec.uuidHex, fieldName: "password"))

        // Backgrounding path: drop plaintext but DO NOT wipe/lock the session.
        vm.hideAll()
        XCTAssertNil(vm.revealedValue(recordUuidHex: rec.uuidHex, fieldName: "password"))
        XCTAssertEqual(session.wipeCount, 0, "hideAll must not wipe the session")
    }

    func testSelectUnknownBlockSurfacesTypedError() async {
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [], recordsByBlock: [:])
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.selectBlock(BlockSummary(uuid: [0xde], name: "x", createdAtMs: 0, lastModMs: 0))
        XCTAssertEqual(vm.error, .blockNotFound("de"))
        XCTAssertNil(vm.records)
    }

    func testHasMoveTargetsFalseWithSingleBlock() async {
        let block = BlockSummary(uuid: [7], name: "Logins", createdAtMs: 1, lastModMs: 2)
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [block], recordsByBlock: [:])
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        XCTAssertFalse(vm.hasMoveTargets)
    }

    func testHasMoveTargetsTrueWithTwoBlocks() async {
        let logins = BlockSummary(uuid: [7], name: "Logins", createdAtMs: 1, lastModMs: 2)
        let cards = BlockSummary(uuid: [8], name: "Cards", createdAtMs: 1, lastModMs: 2)
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [logins, cards], recordsByBlock: [:])
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        XCTAssertTrue(vm.hasMoveTargets)
    }

    // MARK: - session sync (#101)

    func testReloadFromDiskReloadsBlocks() async throws {
        let reveals = CallCounter()
        let (session, block, _) = makeSession { reveals.increment() }
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks(); await vm.selectBlock(block)
        let merged = BlockSummary(uuid: [8], name: "Merged", createdAtMs: 3, lastModMs: 4)
        session.blocksAfterRefresh = [block, merged]
        let readsBefore = session.readCount

        let reloaded = await vm.reloadFromDisk(stateDir: "/state")
        XCTAssertTrue(reloaded)

        XCTAssertEqual(session.refreshCount, 1)
        XCTAssertEqual(session.lastRefreshStateDir, "/state")
        XCTAssertEqual(vm.blocks, [block, merged])
        XCTAssertEqual(session.readCount, readsBefore + 1, "open block re-read")
        XCTAssertNil(vm.error)
    }

    func testReloadFromDiskFailureSurfacesErrorAndKeepsBlocks() async {
        let (session, block, _) = makeSession {}
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        session.blocksAfterRefresh = []
        session.failNextRefresh = .corruptVault("rollback")

        let reloaded = await vm.reloadFromDisk(stateDir: "/state")
        XCTAssertFalse(reloaded,
                       "a refused refresh must report failure so a sheet stays open")

        XCTAssertEqual(vm.error, .corruptVault("rollback"))
        XCTAssertEqual(vm.blocks, [block], "a refused refresh must not reload")
    }

    func testVaultChangedOnDiskErrorSurfacesOnWrite() async {
        let (session, _, _) = makeSession {}
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        session.failNextWrite = .vaultChangedOnDisk
        vm.startCreateBlock()

        await vm.confirmBlockName("Archive")

        XCTAssertEqual(vm.error, .vaultChangedOnDisk)
        XCTAssertEqual(vm.blockNameDialog, .create, "refused write keeps the dialog open")
    }

    func testReloadFromDiskClearsStaleVaultChangedOnDiskWithNoBlockSelected() async {
        let (session, _, _) = makeSession {}
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        session.failNextWrite = .vaultChangedOnDisk
        vm.startCreateBlock()
        await vm.confirmBlockName("Archive")
        XCTAssertEqual(vm.error, .vaultChangedOnDisk)

        await vm.reloadFromDisk(stateDir: "/state")

        XCTAssertNil(vm.error, "a successful reload must drop the refused-write message")
    }

    func testLoadBlocksDoesNotClearVaultChangedOnDisk() async {
        let (session, _, _) = makeSession {}
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        session.failNextWrite = .vaultChangedOnDisk
        vm.startCreateBlock()
        await vm.confirmBlockName("Archive")

        await vm.loadBlocks()

        XCTAssertEqual(vm.error, .vaultChangedOnDisk,
                       "a plain re-read of the stale handle must keep the warning (M2)")
    }

    func testSessionRefreshedClearsOnlyVaultChangedOnDisk() async {
        let (session, _, _) = makeSession {}
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.loadBlocks()
        session.failNextWrite = .vaultChangedOnDisk
        vm.startCreateBlock()
        await vm.confirmBlockName("Archive")
        await vm.sessionRefreshed()
        XCTAssertNil(vm.error)

        session.failNextWrite = .corruptVault("x")
        vm.startCreateBlock()
        await vm.confirmBlockName("Archive")
        await vm.sessionRefreshed()
        XCTAssertEqual(vm.error, .corruptVault("x"), "unrelated errors stay visible")
    }
}
