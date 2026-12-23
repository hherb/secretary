import Foundation
import XCTest
import SecretaryVaultAccess
import SecretaryVaultAccessTesting
@testable import SecretaryVaultAccessUI

/// #736: the real session can block on its lock behind a whole sync pass, so the
/// browse VM must never call it on the main thread.
@MainActor
final class VaultBrowseViewModelOffMainTests: XCTestCase {
    private let logins = BlockSummary(uuid: [7], name: "Logins", createdAtMs: 1, lastModMs: 2)
    private let cards = BlockSummary(uuid: [8], name: "Cards", createdAtMs: 1, lastModMs: 2)

    private func record(_ byte: UInt8) -> RecordView {
        RecordView(uuid: Array(repeating: byte, count: 16), type: "login", tags: [], fields: [])
    }

    private func makeSession() -> FakeVaultSession {
        FakeVaultSession(vaultUuidHex: "ab", blocks: [logins, cards],
                         recordsByBlock: [[7]: [record(1)], [8]: [record(2), record(3)]])
    }

    func testEverySessionCallRunsOffTheMainThread() async {
        let session = makeSession()
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())

        await vm.loadBlocks()
        await vm.selectBlock(logins)
        await vm.refresh()
        vm.showDeleted = true
        await vm.pendingReload?.value
        await vm.delete(record: record(1))
        await vm.restore(record: record(1))
        vm.startCreateBlock()
        await vm.confirmBlockName("Archive")
        vm.startMoveRecord(record(1))
        await vm.confirmMove(target: cards)
        await vm.sessionRefreshed()
        _ = await vm.reloadFromDisk(stateDir: "/state")
        await vm.lock().value

        XCTAssertNil(vm.error)
        XCTAssertEqual(session.wipeCount, 1)
        XCTAssertEqual(session.mainThreadCalls, 0, "a session call ran on the main thread")
    }

    /// Reads can now interleave: a read that finishes after a newer one must not
    /// overwrite it with the older block's records.
    func testAStaleReadDoesNotOverwriteANewerSelection() async {
        let session = makeSession()
        let started = expectation(description: "the Logins read started")
        let release = DispatchSemaphore(value: 0)
        session.onReadBlock = { uuid in
            guard uuid == [7] else { return }
            started.fulfill()
            release.wait()
        }
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())

        let first = Task { await vm.selectBlock(logins) }
        await fulfillment(of: [started], timeout: 5)
        await vm.selectBlock(cards)
        release.signal()
        await first.value

        XCTAssertEqual(vm.records?.map(\.uuid), [record(2).uuid, record(3).uuid],
                       "the newer selection's records must win")
    }
}
