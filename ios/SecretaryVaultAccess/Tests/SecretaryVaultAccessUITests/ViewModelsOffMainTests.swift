import Foundation
import XCTest
import SecretaryVaultAccess
import SecretaryVaultAccessTesting
@testable import SecretaryVaultAccessUI

/// Holds the FIRST call open until `release()`; later calls pass straight through.
private final class FirstCallLatch: @unchecked Sendable {
    let started: XCTestExpectation
    private let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var calls = 0

    init(_ started: XCTestExpectation) { self.started = started }

    func hold() {
        let first = lock.withLock { calls += 1; return calls == 1 }
        guard first else { return }
        started.fulfill()
        semaphore.wait()
    }

    func release() { semaphore.signal() }
}

/// #933: the record-edit, trash, settings and device-slot VMs (and the browse
/// VM's reveal) must never call the session, or a port it conforms to, on the
/// main thread: the real session holds its lock for a whole sync pass.
@MainActor
final class ViewModelsOffMainTests: XCTestCase {
    private let block: [UInt8] = [7]

    private func tb(_ b: UInt8, at ms: UInt64) -> TrashedBlockInfo {
        TrashedBlockInfo(blockUuid: [b], blockName: "n\(b)", tombstonedAtMs: ms, tombstonedBy: [0])
    }

    private func retargetableGate() -> RetargetableReauthGate {
        RetargetableReauthGate(window: .seconds(120), initialAuthAt: nil,
                               clock: { MonotonicInstant(nanoseconds: 1) },
                               makeDelegate: { _, _ in FakeWriteReauthGate() })
    }

    func testRecordEditCommitRunsOffTheMainThread() async {
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [], recordsByBlock: [block: []])
        let add = RecordEditViewModel(session: session, blockUuid: block, mode: .add,
                                      gate: FakeWriteReauthGate())
        add.recordType = "login"
        await add.commit()
        XCTAssertTrue(add.committed)

        let uuid = Array(repeating: UInt8(0xA0), count: 16)   // the fake's first minted uuid
        let edit = RecordEditViewModel(session: session, blockUuid: block,
                                       mode: .edit(recordUuid: uuid), gate: FakeWriteReauthGate())
        await edit.load(record: RecordView(uuid: uuid, type: "login", tags: [], fields: [])).value
        edit.recordType = "note"
        await edit.commit()
        XCTAssertTrue(edit.committed)
        XCTAssertNil(edit.error)
        XCTAssertEqual(session.mainThreadCalls, 0, "a session call ran on the main thread")
    }

    /// #980: the edit form's prefill reveals each field, an FFI call per field.
    func testRecordEditPrefillRevealsOffTheMainThread() async {
        let ranOnMain = LockedFlag()
        let field = FieldView(name: "password", kind: .text) {
            ranOnMain.set(Thread.isMainThread)
            return .text("hunter2")
        }
        let uuid: [UInt8] = [0xE1]
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [], recordsByBlock: [block: []])
        let vm = RecordEditViewModel(session: session, blockUuid: block,
                                     mode: .edit(recordUuid: uuid), gate: FakeWriteReauthGate())
        await vm.load(record: RecordView(uuid: uuid, type: "login", tags: [], fields: [field])).value

        XCTAssertFalse(ranOnMain.value, "the prefill's reveal ran on the main thread")
        XCTAssertEqual(vm.fields.map(\.rawText), ["hunter2"])
        XCTAssertTrue(vm.hasLoaded)
    }

    /// A Save issued while the prefill is still revealing must not write the
    /// empty starting rows over the record's real values.
    func testACommitDuringThePrefillWritesNothing() async throws {
        let uuid: [UInt8] = [0xE2]
        let latch = FirstCallLatch(expectation(description: "the prefill's reveal started"))
        let field = FieldView(name: "user", kind: .text) {
            latch.hold()
            return .text("alice")
        }
        let existing = RecordView(uuid: uuid, type: "login", tags: [], fields: [field])
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [], recordsByBlock: [block: [existing]])
        let vm = RecordEditViewModel(session: session, blockUuid: block,
                                     mode: .edit(recordUuid: uuid), gate: FakeWriteReauthGate())

        let load = vm.load(record: existing)
        await fulfillment(of: [latch.started], timeout: 5)
        XCTAssertFalse(vm.hasLoaded)
        await vm.commit()
        latch.release()
        await load.value

        XCTAssertFalse(vm.committed, "a commit before the prefill landed must be refused")
        let stored = try XCTUnwrap(try session.readBlock(blockUuid: block, includeDeleted: false).first)
        XCTAssertEqual(stored.type, "login")
        XCTAssertEqual(stored.fields.map(\.name), ["user"], "the record's fields were overwritten")
        XCTAssertEqual(vm.fields.map(\.rawText), ["alice"])
    }

    /// An edit VM that was never prefilled holds empty rows; it must not write them.
    func testAnEditThatWasNeverLoadedCannotCommit() async throws {
        let uuid: [UInt8] = [0xE3]
        let existing = RecordView(uuid: uuid, type: "login", tags: [],
                                  fields: [FieldView(name: "user", kind: .text) { .text("alice") }])
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [], recordsByBlock: [block: [existing]])
        let vm = RecordEditViewModel(session: session, blockUuid: block,
                                     mode: .edit(recordUuid: uuid), gate: FakeWriteReauthGate())
        XCTAssertFalse(vm.hasLoaded)
        vm.recordType = "note"
        await vm.commit()

        XCTAssertFalse(vm.committed)
        let stored = try XCTUnwrap(try session.readBlock(blockUuid: block, includeDeleted: false).first)
        XCTAssertEqual(stored.fields.map(\.name), ["user"])
    }

    func testTrashCallsRunOffTheMainThread() async {
        let port = FakeTrashPort(trashedBlocks: [tb(1, at: 100), tb(2, at: 200), tb(3, at: 300)],
                                 expiredEntries: [ExpiredEntryInfo(blockUuid: [3], tombstonedAtMs: 1, ageMs: 2)])
        let settings = FakeSettingsPort()
        let vm = TrashViewModel(port: port, settingsPort: settings, gate: FakeWriteReauthGate())

        await vm.load()
        await vm.previewRetention()
        await vm.restore(uuid: [1])
        await vm.purge(uuid: [2])
        await vm.runRetention()
        await vm.emptyTrash()

        XCTAssertNil(vm.error)
        XCTAssertNotNil(vm.preview)
        XCTAssertEqual(port.restoredUuids, [[1]])
        XCTAssertEqual(port.purgedUuids, [[2]])
        XCTAssertEqual(port.emptyTrashCount, 1)
        XCTAssertEqual(port.mainThreadCalls, 0, "a trash call ran on the main thread")
        XCTAssertEqual(settings.mainThreadCalls, 0, "a settings read ran on the main thread")
    }

    /// A list read that finishes after a newer one (here, the reload after a
    /// restore) must not put the pre-restore list back on screen.
    func testAStaleTrashLoadDoesNotOverwriteANewerOne() async {
        let port = FakeTrashPort(trashedBlocks: [tb(1, at: 100), tb(2, at: 200)])
        let latch = FirstCallLatch(expectation(description: "the first list read started"))
        port.onListTrashedBlocks = { latch.hold() }
        let vm = TrashViewModel(port: port, gate: FakeWriteReauthGate())

        let first = Task { await vm.load() }
        await fulfillment(of: [latch.started], timeout: 5)
        await vm.restore(uuid: [1])
        latch.release()
        await first.value

        XCTAssertEqual(vm.entries.map(\.blockUuid), [[2]], "the restored block must stay off the list")
    }

    func testSettingsCallsRunOffTheMainThread() async {
        let port = FakeSettingsPort()
        let vm = SettingsViewModel(port: port, gate: retargetableGate())
        await vm.load()
        vm.setRetentionDays(30)
        await vm.save()
        XCTAssertNil(vm.error)
        XCTAssertEqual(port.writtenSettings.count, 1)
        XCTAssertEqual(port.mainThreadCalls, 0, "a settings call ran on the main thread")
    }

    /// A save issued while the screen's load is still in flight must wait for it:
    /// saving first would write the bounds defaults the controls start with over
    /// the user's persisted settings. The load then replaces the values the save
    /// was asked to write, so it writes nothing and claims nothing.
    func testASaveWaitsForAnInFlightLoad() async {
        let persisted = VaultSettings(autoLockTimeoutMs: 600_000, requirePasswordBeforeEdits: true,
                                      reauthGraceWindowMs: 600_000, retentionWindowMs: 30 * 86_400_000)
        let port = FakeSettingsPort(settings: persisted)
        let latch = FirstCallLatch(expectation(description: "the load's read started"))
        port.onReadSettings = { latch.hold() }
        let vm = SettingsViewModel(port: port, gate: retargetableGate())

        let load = Task { await vm.load() }
        await fulfillment(of: [latch.started], timeout: 5)
        let save = Task { await vm.save() }
        for _ in 0..<1000 where !vm.isWriting { await Task.yield() }
        XCTAssertTrue(vm.isWriting, "the save never started")
        // Give a save that does not wait time to write while the load is held.
        for _ in 0..<20 where port.writtenSettings.isEmpty {
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        latch.release()
        await load.value
        await save.value

        XCTAssertEqual(port.writtenSettings, [], "the save must not write the defaults")
        XCTAssertNil(vm.banner, "no write happened, so nothing may say it was saved")
        XCTAssertEqual(vm.retentionDays, 30)
        XCTAssertTrue(vm.hasLoaded)
    }

    /// The awaited load failed, so the controls hold the bounds defaults: the
    /// save must not write them over the persisted settings.
    func testASaveAfterAFailedInFlightLoadWritesNothing() async {
        let port = FakeSettingsPort()
        port.failNextRead = .corruptVault("x")
        let latch = FirstCallLatch(expectation(description: "the load's read started"))
        port.onReadSettings = { latch.hold() }
        let vm = SettingsViewModel(port: port, gate: retargetableGate())

        let load = Task { await vm.load() }
        await fulfillment(of: [latch.started], timeout: 5)
        let save = Task { await vm.save() }
        for _ in 0..<1000 where !vm.isWriting { await Task.yield() }
        XCTAssertTrue(vm.isWriting, "the save never started")
        latch.release()
        await load.value
        await save.value

        XCTAssertEqual(port.writtenSettings, [])
        XCTAssertNotNil(vm.error)
        XCTAssertNil(vm.banner)
    }

    /// A load that lands while a save is between its re-auth and its write must
    /// change neither what the save writes nor what the screen then shows.
    func testALoadLandingMidSaveDoesNotChangeWhatIsWritten() async {
        let port = FakeSettingsPort()                       // persisted: 90 days
        let vm = SettingsViewModel(port: port, gate: retargetableGate())
        await vm.load()
        let latch = FirstCallLatch(expectation(description: "the save's re-read started"))
        port.onReadSettings = { latch.hold() }
        vm.setRetentionDays(30)

        let save = Task { await vm.save() }
        await fulfillment(of: [latch.started], timeout: 5)
        await vm.load()                                     // lands with 90 days
        latch.release()
        await save.value

        XCTAssertEqual(port.writtenSettings.map(\.retentionWindowMs), [30 * 86_400_000])
        XCTAssertEqual(vm.retentionDays, 30, "the screen must show what was written")
        XCTAssertNotNil(vm.banner)
    }

    /// The retention sheet's count and the purge must use one window. A load
    /// still in flight when the sheet opens has not refreshed the cached window,
    /// and landing between preview and purge it changes it: here the load read
    /// 7 days before the setting moved to 14, so it caches 7 after the preview
    /// showed 14.
    func testARetentionPurgeUsesThePreviewsWindow() async {
        let sevenDays: UInt64 = 7 * 86_400_000, fourteenDays: UInt64 = 14 * 86_400_000
        let port = FakeTrashPort(trashedBlocks: [tb(1, at: 100)])
        let settings = FakeSettingsPort(settings: VaultSettings(
            autoLockTimeoutMs: 600_000, requirePasswordBeforeEdits: true,
            reauthGraceWindowMs: 120_000, retentionWindowMs: sevenDays))
        let latch = FirstCallLatch(expectation(description: "the load's list read started"))
        port.onListTrashedBlocks = { latch.hold() }
        let vm = TrashViewModel(port: port, settingsPort: settings, gate: FakeWriteReauthGate())

        let load = Task { await vm.load() }
        await fulfillment(of: [latch.started], timeout: 5)   // the load has read 7 days
        settings.settings.retentionWindowMs = fourteenDays
        await vm.previewRetention()
        latch.release()
        await load.value
        XCTAssertEqual(vm.retentionWindowMs, sevenDays)
        await vm.runRetention()

        XCTAssertEqual(vm.previewWindowMs, fourteenDays)
        XCTAssertEqual(port.previewWindows, [fourteenDays], "the preview did not read the current window")
        XCTAssertEqual(port.autoPurgeWindows, [fourteenDays], "the purge used a window the sheet never showed")
    }

    /// Closing the retention sheet drops a preview still being computed, so a
    /// reopened sheet does not flash it.
    func testClearPreviewDropsAnInFlightPreview() async {
        let port = FakeTrashPort(expiredEntries: [ExpiredEntryInfo(blockUuid: [3], tombstonedAtMs: 1, ageMs: 2)])
        let settings = FakeSettingsPort()
        let latch = FirstCallLatch(expectation(description: "the preview's settings read started"))
        settings.onReadSettings = { latch.hold() }
        let vm = TrashViewModel(port: port, settingsPort: settings, gate: FakeWriteReauthGate())

        let preview = Task { await vm.previewRetention() }
        await fulfillment(of: [latch.started], timeout: 5)
        vm.clearPreview()
        latch.release()
        await preview.value

        XCTAssertNil(vm.preview)
        XCTAssertNil(vm.previewWindowMs)
    }

    func testDeviceSlotForgetRunsOffTheMainThread() async {
        let port = FakeDeviceSlotPort()
        let vm = DeviceSlotViewModel(port: port, gate: FakeWriteReauthGate())
        await vm.forget()
        XCTAssertEqual(vm.state, .forgotten)
        XCTAssertEqual(port.forgetCallCount, 1)
        XCTAssertEqual(port.mainThreadCalls, 0, "forgetThisDevice ran on the main thread")
    }

    func testRevealRunsOffTheMainThread() async {
        let onMain = expectation(description: "reveal ran")
        let ranOnMain = LockedFlag()
        let field = FieldView(name: "password", kind: .text) {
            ranOnMain.set(Thread.isMainThread)
            onMain.fulfill()
            return .text("hunter2")
        }
        let record = RecordView(uuid: Array(repeating: 1, count: 16), type: "login", tags: [], fields: [field])
        let session = FakeVaultSession(vaultUuidHex: "ab",
                                       blocks: [BlockSummary(uuid: block, name: "B", createdAtMs: 1, lastModMs: 2)],
                                       recordsByBlock: [block: [record]])
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.selectBlock(BlockSummary(uuid: block, name: "B", createdAtMs: 1, lastModMs: 2))

        await vm.reveal(record: record, field: field)
        await fulfillment(of: [onMain], timeout: 5)

        XCTAssertFalse(ranOnMain.value, "reveal ran on the main thread")
        XCTAssertEqual(vm.revealedValue(recordUuidHex: record.uuidHex, fieldName: "password"), .text("hunter2"))
    }

    /// Backgrounding hides every revealed value. A reveal still running at that
    /// moment must not put its plaintext back on screen when it finishes.
    func testARevealFinishingAfterHideAllDoesNotLand() async {
        let latch = FirstCallLatch(expectation(description: "the reveal started"))
        let field = FieldView(name: "password", kind: .text) {
            latch.hold()
            return .text("hunter2")
        }
        let record = RecordView(uuid: Array(repeating: 1, count: 16), type: "login", tags: [], fields: [field])
        let summary = BlockSummary(uuid: block, name: "B", createdAtMs: 1, lastModMs: 2)
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [summary],
                                       recordsByBlock: [block: [record]])
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.selectBlock(summary)

        let reveal = Task { await vm.reveal(record: record, field: field) }
        await fulfillment(of: [latch.started], timeout: 5)
        vm.hideAll()
        latch.release()
        await reveal.value

        XCTAssertNil(vm.revealedValue(recordUuidHex: record.uuidHex, fieldName: "password"))
        XCTAssertNil(vm.error)
    }

    /// A re-read (block switch, refresh) drops revealed plaintext; a reveal
    /// still running across it must not put its value back.
    func testARevealOvertakenByAReReadDoesNotLand() async {
        let latch = FirstCallLatch(expectation(description: "the reveal started"))
        let field = FieldView(name: "password", kind: .text) {
            latch.hold()
            return .text("hunter2")
        }
        let record = RecordView(uuid: Array(repeating: 1, count: 16), type: "login", tags: [], fields: [field])
        let summary = BlockSummary(uuid: block, name: "B", createdAtMs: 1, lastModMs: 2)
        let session = FakeVaultSession(vaultUuidHex: "ab", blocks: [summary],
                                       recordsByBlock: [block: [record]])
        let vm = VaultBrowseViewModel(session: session, gate: FakeWriteReauthGate())
        await vm.selectBlock(summary)

        let reveal = Task { await vm.reveal(record: record, field: field) }
        await fulfillment(of: [latch.started], timeout: 5)
        await vm.selectBlock(summary)
        latch.release()
        await reveal.value

        XCTAssertNil(vm.revealedValue(recordUuidHex: record.uuidHex, fieldName: "password"))
    }
}

private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = true
    func set(_ v: Bool) { lock.withLock { flag = v } }
    var value: Bool { lock.withLock { flag } }
}
