import Foundation
import Combine
import SecretaryVaultAccess

/// Drives the read-only browse screen. Owns the `VaultSession` and is the single
/// place that decides WHEN secret material is materialized (reveal) and WHEN it
/// is released (hide/lock). Host-testable with `FakeVaultSession`.
///
/// Every session call runs through `runOffMainActor` (#736): the real session
/// holds its lock, and the bridge's identity lock, for a whole sync pass, so a
/// call made inline on the main actor froze the UI until the pass finished.
@MainActor
public final class VaultBrowseViewModel: ObservableObject {
    @Published public private(set) var blocks: [BlockSummary] = []
    @Published public private(set) var records: [RecordView]?
    @Published public private(set) var error: VaultAccessError?
    /// Currently-revealed plaintext, keyed "<recordUuidHex>/<fieldName>". Kept as
    /// small + short-lived as possible; cleared on hide / lock / background.
    @Published public private(set) var revealed: [String: RevealedValue] = [:]

    /// When false (default) the browse list shows only live records. The Rust
    /// gate withholds tombstoned records; toggling RE-READS the selected block
    /// with the new flag (the client never holds withheld data).
    @Published public var showDeleted = false {
        didSet {
            guard showDeleted != oldValue, let blockUuid = selectedBlockUuid else { return }
            pendingReload = Task { await reload(blockUuid: blockUuid) }
        }
    }

    /// The re-read the last `showDeleted` toggle started. A `didSet` cannot
    /// await, so a caller that needs the re-read finished awaits this.
    public private(set) var pendingReload: Task<Void, Never>?

    /// True while a write (including its re-auth prompt) is in flight. The write
    /// runs off the main actor, so the VM can re-enter meanwhile: this flag is the
    /// guard that rejects a second write (see `reauthedWrite`), and it also
    /// disables the swipe/dialog buttons.
    @Published public private(set) var isWriting = false

    /// Drives the block-name prompt. nil = closed. `.create` = new block;
    /// `.rename` carries the block being renamed.
    public enum BlockNameDialog: Equatable { case create; case rename(block: BlockSummary) }
    @Published public private(set) var blockNameDialog: BlockNameDialog?

    /// The record currently being moved (drives the target-block picker sheet). nil = none.
    @Published public private(set) var movingRecord: RecordView?

    /// The currently-selected block uuid, so delete/restore can re-read it.
    private var selectedBlockUuid: [UInt8]?

    /// Bumped by every read. Reads can interleave now that they suspend, so one
    /// that finishes after a newer one started drops its result.
    private var blocksGeneration = 0
    private(set) var readGeneration = 0
    /// The read that produced `records`. Once a newer read is issued, the session
    /// may already have wiped these records' reveal handles, so `reveal` ignores
    /// them until the new records land.
    private var recordsGeneration = 0
    /// Bumped by `hideAll` (and so `lock`), so an in-flight reveal can tell it
    /// was hidden while it ran.
    private var hideEpoch = 0

    /// The last block read issued. Each read waits for the one before it, so the
    /// session finishes them in the order they were issued. That matters: the
    /// session keeps only the block it read LAST alive for the `reveal` closures,
    /// so a stale read finishing last would wipe the handles of the records on
    /// screen.
    private var readTail: Task<Void, Never>?

    private let session: VaultSession
    private let gate: WriteReauthGate
    private let trashPort: TrashPort?
    private let settingsPort: SettingsPort?
    public init(session: VaultSession, gate: WriteReauthGate, trashPort: TrashPort? = nil,
                settingsPort: SettingsPort? = nil) {
        self.session = session
        self.gate = gate
        self.trashPort = trashPort
        self.settingsPort = settingsPort
    }

    public var vaultUuidHex: String { session.vaultUuidHex }

    public func loadBlocks() async {
        blocksGeneration &+= 1
        let generation = blocksGeneration
        let session = self.session
        let summaries = await runOffMainActor { session.blockSummaries() }
        guard generation == blocksGeneration else { return }
        // The settings block is app state, not a user block (#822).
        blocks = summaries.filter { !$0.isAppSettingsBlock }
    }

    /// The session's manifest was refreshed from disk (a sync pass changed it, or
    /// Reload). Only a real refresh lifts a refused-write message (#101): a plain
    /// `loadBlocks` re-reads the same stale handle, and the next write would still
    /// be refused. Other errors stay. Then reload the block list and the open block.
    public func sessionRefreshed() async {
        if error == .vaultChangedOnDisk { error = nil }
        await loadBlocks()
        await refresh()
    }

    public func selectBlock(_ block: BlockSummary) async {
        selectedBlockUuid = block.uuid
        await reload(blockUuid: block.uuid)
    }

    /// Read `blockUuid` into `records`, mapping any failure to `error` and
    /// clearing `records`. Always drops revealed plaintext first — a reload must
    /// never carry a stale reveal across the new read (block switch, refresh, or
    /// post-mutation re-read) — and again when the records land, since a reveal
    /// can happen while the read is suspended. A read superseded by a newer one
    /// changes nothing, and is skipped if it has not started yet.
    private func reload(blockUuid: [UInt8]) async {
        error = nil
        revealed.removeAll()
        readGeneration &+= 1
        let generation = readGeneration
        let includeDeleted = showDeleted
        let previous = readTail
        let read = Task {
            await previous?.value
            await self.read(blockUuid: blockUuid, includeDeleted: includeDeleted,
                            generation: generation)
        }
        readTail = read
        await read.value
    }

    private func read(blockUuid: [UInt8], includeDeleted: Bool, generation: Int) async {
        guard generation == readGeneration else { return }
        let session = self.session
        do {
            let read = try await runOffMainActor {
                try session.readBlock(blockUuid: blockUuid, includeDeleted: includeDeleted)
            }
            guard generation == readGeneration else { return }
            revealed.removeAll()
            records = read
            recordsGeneration = generation
        } catch let e as VaultAccessError {
            guard generation == readGeneration else { return }
            records = nil
            error = e
        } catch {
            guard generation == readGeneration else { return }
            records = nil
            self.error = .other(foldDiagnostic(error))
        }
    }

    /// Records to display. The Rust gate already withheld tombstoned records
    /// (unless `showDeleted`), so no client-side filtering happens here.
    public var visibleRecords: [RecordView] { records ?? [] }

    /// True when the vault has a candidate target block for a record move (live block count ≥ 2).
    /// Delegates to the pure `MovePolicy`; the SwiftUI screen gates the Move swipe action on this.
    /// UX layer only — the move picker empty-state and the Rust `move_record_impl` guard remain
    /// authoritative (parity with desktop #273 / mobile #429).
    public var hasMoveTargets: Bool { MovePolicy.hasMoveTargets(blockCount: blocks.count) }

    /// Soft-delete a record, then re-read so `visibleRecords` reflects it. The
    /// re-read follows the CURRENT selection: the UI stays live during the write,
    /// so the user may have picked another block by the time it lands.
    public func delete(record: RecordView) async {
        guard let blockUuid = selectedBlockUuid else { return }
        let session = self.session, recordUuid = record.uuid
        _ = await reauthedWrite(reason: "Confirm deleting this entry",
                                onSuccess: { await self.refresh() }) {
            try session.tombstoneRecord(blockUuid: blockUuid, recordUuid: recordUuid)
        }
    }

    /// Restore a soft-deleted record, then re-read.
    public func restore(record: RecordView) async {
        guard let blockUuid = selectedBlockUuid else { return }
        let session = self.session, recordUuid = record.uuid
        _ = await reauthedWrite(reason: "Confirm restoring this entry",
                                onSuccess: { await self.refresh() }) {
            try session.resurrectRecord(blockUuid: blockUuid, recordUuid: recordUuid)
        }
    }

    /// Re-read the currently-selected block (e.g. after the edit sheet writes),
    /// using the VM's own selection rather than a caller-held BlockSummary.
    /// No-op if no block is selected.
    public func refresh() async {
        guard let blockUuid = selectedBlockUuid else { return }
        await reload(blockUuid: blockUuid)
    }

    /// Re-read the manifest from disk into the session (#101), then reload the
    /// block list and the open block. A refused refresh (e.g. a rollback) maps
    /// into `error` and reloads nothing, so the UI keeps showing what it had.
    /// Returns whether the refresh landed, so a caller dismisses a sheet only
    /// on success.
    @discardableResult
    public func reloadFromDisk(stateDir: String) async -> Bool {
        let session = self.session
        do {
            try await runOffMainActor { try session.refreshFromDisk(stateDir: stateDir) }
        } catch let e as VaultAccessError {
            error = e
            return false
        } catch {
            self.error = .other(foldDiagnostic(error))
            return false
        }
        error = nil
        await sessionRefreshed()
        return true
    }

    /// Re-auth, then run a guarded write off the main actor. The `isWriting`
    /// guard is set BEFORE the gate await, so a second action arriving while the
    /// biometric prompt or the write is suspended is rejected here (no second
    /// prompt, no second write) rather than racing into the write body. Returns
    /// false if already writing, if re-auth is refused, or if the write itself
    /// fails — leaving any open dialog/sheet untouched. Returns true on success.
    private func reauthedWrite(reason: String,
                               onSuccess: () async -> Void,
                               op: @Sendable () throws -> Void) async -> Bool {
        guard !isWriting else { return false }
        isWriting = true
        defer { isWriting = false }
        do {
            try await gate.authorizeWrite(reason: reason)
        } catch let e as VaultAccessError {
            error = e
            return false
        } catch {
            self.error = .reauthFailed(foldDiagnostic(error))
            return false
        }
        do {
            try await runOffMainActor(op)
        } catch let e as VaultAccessError {
            error = e
            return false
        } catch {
            self.error = .other(foldDiagnostic(error))
            return false
        }
        await onSuccess()
        return true
    }

    /// Composite reveal-map key. Collision-safe: `recordUuidHex` is always
    /// exactly 32 lowercase hex chars (hex of a 16-byte UUID, charset [0-9a-f]),
    /// so it can never contain the "/" separator nor be confused with a field
    /// name — no `(record, field)` pair can alias another's key even though
    /// field names are arbitrary vault-supplied strings.
    private func key(_ recordUuidHex: String, _ fieldName: String) -> String {
        "\(recordUuidHex)/\(fieldName)"
    }

    /// Materialize one field's plaintext on explicit user action. Takes the full
    /// `FieldView` (not just string ids) because it must call `field.reveal()` —
    /// the on-demand closure that pulls plaintext across the FFI boundary.
    ///
    /// The closure runs off the main actor (#933) as defence in depth: today's
    /// real closure takes only its own field handle's lock, not the session lock,
    /// but it is an FFI call made from a UI action and nothing pins it staying
    /// that cheap. A reveal that a newer read, `hideAll` or `lock` overtook while it ran
    /// drops its result, so plaintext never lands after the screen hid it.
    public func reveal(record: RecordView, field: FieldView) async {
        guard recordsGeneration == readGeneration else { return }  // replaced records
        let generation = readGeneration, epoch = hideEpoch
        let reveal = field.reveal
        let stillWanted = { generation == self.readGeneration && epoch == self.hideEpoch }
        do {
            let value = try await runOffMainActor { try reveal() }
            guard stillWanted() else { return }
            revealed[key(record.uuidHex, field.name)] = value
        } catch let e as VaultAccessError {
            guard stillWanted() else { return }
            error = e
        } catch {
            guard stillWanted() else { return }
            self.error = .other(foldDiagnostic(error))
        }
    }

    public func revealedValue(recordUuidHex: String, fieldName: String) -> RevealedValue? {
        revealed[key(recordUuidHex, fieldName)]
    }

    public func hide(recordUuidHex: String, fieldName: String) {
        revealed[key(recordUuidHex, fieldName)] = nil
    }

    /// Drop all revealed plaintext (e.g. on backgrounding) without locking.
    public func hideAll() { hideEpoch &+= 1; revealed.removeAll() }

    /// Lock the vault: drop all plaintext AND release the session's handles.
    /// After `lock`, this VM should be discarded (route back to unlock).
    /// The revealed plaintext and the sheets are cleared before this returns;
    /// the session `wipe` runs off the main actor (it waits for the session lock,
    /// which a sync pass can hold) and finishes when the returned task does.
    @discardableResult
    public func lock() -> Task<Void, Never> {
        hideAll()
        blockNameDialog = nil
        movingRecord = nil
        let session = self.session
        return Task { await runOffMainActor { session.wipe() } }
    }

    /// Open the name prompt for a NEW block. Clears any prior `error` first: the
    /// block-name sheet renders `error` inline, so a stale message from an earlier
    /// reveal/read/write must not greet a fresh create.
    public func startCreateBlock() { error = nil; blockNameDialog = .create }
    /// Open the name prompt to RENAME `block` (pre-binds the current name in the UI).
    /// Clears any prior `error` first (see `startCreateBlock`).
    public func startRenameBlock(_ block: BlockSummary) { error = nil; blockNameDialog = .rename(block: block) }
    /// Dismiss the block-name prompt without writing.
    public func cancelBlockNameDialog() { blockNameDialog = nil }

    /// Begin moving `record` — opens the target-block picker.
    public func startMoveRecord(_ record: RecordView) { movingRecord = record }
    /// Dismiss the move picker without writing.
    public func cancelMove() { movingRecord = nil }

    /// Confirm a move into `target`. Rejects a same-block move as a UI guard
    /// (`.invalidArgument`, no write, picker stays open). On success the SOURCE
    /// block is re-read (so the tombstone shows with show-deleted on) and the
    /// picker cleared; on a failed write the picker stays open with `error` set.
    public func confirmMove(target: BlockSummary) async {
        guard let record = movingRecord else { return }
        guard let source = selectedBlockUuid else { return }
        guard target.uuid != source else {
            error = .invalidArgument("source and target block must differ")
            return
        }
        let session = self.session, targetUuid = target.uuid, recordUuid = record.uuid
        let ok = await reauthedWrite(reason: "Confirm moving this entry",
                                     onSuccess: { await self.refresh() }) {
            try session.moveRecord(sourceBlockUuid: source,
                                   targetBlockUuid: targetUuid,
                                   sourceRecordUuid: recordUuid)
        }
        if ok { movingRecord = nil }
    }

    /// Confirm the block-name prompt. Blank names are rejected as a UI policy
    /// (the spec/FFI permit empty block names; the UI requires a non-blank one) —
    /// this surfaces `.invalidArgument` WITHOUT writing and keeps the dialog open.
    /// On a successful write the block LIST is reloaded and the dialog cleared;
    /// on a failed write the dialog stays open with `error` set.
    public func confirmBlockName(_ name: String) async {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            error = .invalidArgument("block name must not be blank")
            return
        }
        guard let dialog = blockNameDialog else { return }
        // Only the rename target's uuid crosses into the off-main write.
        let session = self.session
        let renameUuid: [UInt8]?
        switch dialog {
        case .create: renameUuid = nil
        case .rename(let block): renameUuid = block.uuid
        }
        let ok = await reauthedWrite(reason: "Confirm saving this block",
                                     onSuccess: { await self.loadBlocks() }) {
            if let renameUuid {
                try session.renameBlock(blockUuid: renameUuid, newName: trimmed)
            } else {
                try session.createBlock(blockName: trimmed)
            }
        }
        if ok { blockNameDialog = nil }
    }

    /// True when `candidate` collides (case-insensitively, trimmed) with an existing
    /// block's name, EXCLUDING the block currently being renamed. Drives the block-name
    /// sheet's warn-but-allow affordance (`BlockNameSheet`); the write path
    /// (`confirmBlockName`) is unchanged — duplicate names remain writable. Reads the
    /// active dialog to pick the exclude-uuid: `.rename` excludes its own block (so a
    /// no-op rename never warns); `.create`/`.none` exclude nothing.
    public func blockNameCollides(_ candidate: String) -> Bool {
        let excludeUuid: [UInt8]?
        switch blockNameDialog {
        case .rename(let block): excludeUuid = block.uuid
        case .create, .none:     excludeUuid = nil
        }
        return BlockNamePolicy.hasNameCollision(candidate: candidate, existing: blocks, excludeUuid: excludeUuid)
    }

    /// Build a record-edit VM bound to this session + the selected block.
    /// Returns nil if no block is selected. The edit screen calls `commit()`;
    /// on success the browse screen re-selects the block to refresh the list.
    public func makeEditViewModel(mode: RecordEditViewModel.Mode) -> RecordEditViewModel? {
        guard let blockUuid = selectedBlockUuid else { return nil }
        return RecordEditViewModel(session: session, blockUuid: blockUuid, mode: mode, gate: gate)
    }

    /// Build the Trash browser VM sharing this session's re-auth gate. Passes the
    /// settings port so the retention path reads the per-vault window.
    /// Returns nil when no trash port was injected (e.g. in browse-only tests).
    public func makeTrashViewModel() -> TrashViewModel? {
        guard let trashPort else { return nil }
        return TrashViewModel(port: trashPort, settingsPort: settingsPort, gate: gate)
    }

    /// Build the Settings VM sharing this session's settings port + the live
    /// retargetable gate (so a grace-window change takes effect immediately for
    /// EVERY writer). Deriving the settings gate from `gate` by downcast — rather
    /// than a separate injected reference — guarantees the Settings save retargets
    /// the *same* gate instance the record-edit / trash writers use; they cannot
    /// drift apart. Returns nil when the settings port is absent or `gate` is not
    /// a `RetargetableReauthGate` (e.g. browse-only tests with a pass-through gate).
    public func makeSettingsViewModel() -> SettingsViewModel? {
        guard let settingsPort, let retargetableGate = gate as? RetargetableReauthGate else { return nil }
        return SettingsViewModel(port: settingsPort, gate: retargetableGate)
    }

    /// Build the device-slot VM sharing this session's re-auth gate. The CALLER
    /// supplies the port (only the app target can build a `DeviceUnlockCoordinator`
    /// — `SecretaryVaultAccess` and `SecretaryDeviceUnlock` are disjoint packages);
    /// this factory supplies the gate, for the same reason `makeSettingsViewModel`
    /// derives its gate internally rather than accepting one: it guarantees the
    /// forget path is gated by the *same* instance the record-edit / trash / settings
    /// writers use, so they cannot drift apart.
    ///
    /// Non-optional, unlike the trash/settings factories: it needs no port downcast,
    /// and a plain `WriteReauthGate` suffices because forgetting never changes the
    /// grace window and so never retargets. Whether the UI renders the control is
    /// decided by `DeviceSlotViewModel.isEnrolled`, not by a nil factory result.
    public func makeDeviceSlotViewModel(port: DeviceSlotPort) -> DeviceSlotViewModel {
        DeviceSlotViewModel(port: port, gate: gate)
    }
}
