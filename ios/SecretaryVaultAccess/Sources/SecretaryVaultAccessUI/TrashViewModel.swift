import Combine
import SecretaryVaultAccess

/// Host-testable Trash browser view model. Mirrors
/// `VaultBrowseViewModel.reauthedWrite`: the `isWriting` guard is set BEFORE
/// the gate await; a refused re-auth aborts silently (error surfaced, list
/// untouched). Destructive-op reports are surfaced as `purgeNotice` (#411)
/// after the reload.
///
/// Every port call runs through `runOffMainActor` (#933): the real port is the
/// session, which holds its lock for a whole sync pass. Reads can therefore
/// overlap, so each carries a generation and one superseded by a newer read
/// drops its result.
@MainActor
public final class TrashViewModel: ObservableObject {
    @Published public private(set) var entries: [TrashedBlockInfo] = []
    @Published public private(set) var error: VaultAccessError?
    @Published public private(set) var isWriting = false
    /// Populated by `previewRetention()`; drives the retention sheet summary.
    @Published public private(set) var preview: [ExpiredEntryInfo]?
    /// The retention window `preview` was computed with. `runRetention()` purges
    /// with exactly this window, so the purge matches what the sheet showed even
    /// if a `load()` landing later changes `retentionWindowMs` (#933).
    @Published public private(set) var previewWindowMs: UInt64?
    /// The last destructive op's outcome, rendered as an inline banner (#411).
    /// Cleared at the start of any new write; set on a successful op.
    @Published public private(set) var purgeNotice: PurgeNotice?

    private let port: TrashPort
    /// Optional per-vault settings source. When nil (browse-only tests) the
    /// retention window falls back to the frozen default; production injects it.
    private let settingsPort: SettingsPort?
    private let gate: WriteReauthGate
    /// The effective retention window, refreshed on `load()`. Cached (rather than
    /// read on every access) so the accessor stays cheap during SwiftUI render;
    /// the Trash screen's `.onAppear` reload picks up a change made in Settings.
    private var cachedRetentionWindowMs: UInt64
    private var loadGeneration = 0
    private var previewGeneration = 0

    public init(port: TrashPort, settingsPort: SettingsPort? = nil, gate: WriteReauthGate) {
        self.port = port
        self.settingsPort = settingsPort
        self.gate = gate
        self.cachedRetentionWindowMs = port.defaultRetentionWindowMs()
    }

    /// The effective per-vault retention window (persisted setting, or the frozen
    /// default when no settings port is wired or the read fails). Refreshed by `load()`.
    public var retentionWindowMs: UInt64 { cachedRetentionWindowMs }

    /// The persisted retention window, or the frozen default when no settings
    /// port is wired or the read errors. A settings read failure must not block
    /// the Trash list, so it is swallowed here (fall back to the default).
    private nonisolated static func effectiveRetentionWindowMs(port: TrashPort,
                                                               settingsPort: SettingsPort?) -> UInt64 {
        guard let settingsPort else { return port.defaultRetentionWindowMs() }
        return (try? settingsPort.readSettings())?.retentionWindowMs ?? port.defaultRetentionWindowMs()
    }

    public func load() async {
        error = nil
        loadGeneration &+= 1
        let generation = loadGeneration
        let port = self.port, settingsPort = self.settingsPort
        do {
            let (window, listed) = try await runOffMainActor {
                (Self.effectiveRetentionWindowMs(port: port, settingsPort: settingsPort),
                 try port.listTrashedBlocks())
            }
            guard generation == loadGeneration else { return }
            cachedRetentionWindowMs = window
            entries = sortTrashed(listed)
        } catch let e as VaultAccessError {
            guard generation == loadGeneration else { return }
            error = e
        } catch {
            guard generation == loadGeneration else { return }
            self.error = .other(foldDiagnostic(error))
        }
    }

    public func previewRetention() async {
        previewGeneration &+= 1
        let generation = previewGeneration
        let port = self.port, settingsPort = self.settingsPort
        // Read the window here rather than using the cache: a `load()` still in
        // flight has not refreshed it yet, and would leave the default in place.
        let (window, expired) = await runOffMainActor { () -> (UInt64, [ExpiredEntryInfo]) in
            let window = Self.effectiveRetentionWindowMs(port: port, settingsPort: settingsPort)
            return (window, port.expiredTrashEntries(windowMs: window))
        }
        guard generation == previewGeneration else { return }
        previewWindowMs = window
        preview = expired
    }

    /// Drop the cached preview so a reopened retention sheet shows its loading
    /// state instead of flashing the previous run's (now stale) result before
    /// `previewRetention()` recomputes. A preview still running is dropped too.
    public func clearPreview() {
        previewGeneration &+= 1
        preview = nil
        previewWindowMs = nil
    }

    public func restore(uuid: [UInt8]) async {
        let port = self.port
        _ = await reauthedWrite(reason: "Confirm restoring this block") {
            try port.restoreBlock(uuid: uuid)
        }
    }

    public func purge(uuid: [UInt8]) async {
        let port = self.port
        let result = await reauthedWrite(reason: "Confirm permanently deleting this block") {
            try port.purgeBlock(uuid: uuid)
        }
        if result != nil { purgeNotice = formatPurgeNotice(.singlePurge) }
    }

    public func emptyTrash() async {
        let port = self.port
        let report = await reauthedWrite(reason: "Confirm permanently deleting all trashed blocks") {
            try port.emptyTrash()
        }
        if let report {
            purgeNotice = formatPurgeNotice(.emptyTrash(purgedCount: report.purgedCount, filesFailed: report.filesFailed))
        }
    }

    /// Purge with the window the shown preview was computed with (the cached
    /// window when no preview is shown).
    public func runRetention() async {
        let port = self.port, window = previewWindowMs ?? cachedRetentionWindowMs
        let report = await reauthedWrite(reason: "Confirm permanently deleting expired trash") {
            try port.autoPurgeExpired(windowMs: window)
        }
        if let report {
            purgeNotice = formatPurgeNotice(.retention(purgedCount: report.purgedCount, filesFailed: report.filesFailed))
        }
    }

    /// Re-auth, run a guarded write, then reload; returns the op's result (or
    /// nil if the guard/op failed). `isWriting` set before the gate await so a
    /// second action during the biometric prompt is rejected; `purgeNotice`
    /// cleared here so any initiated write supersedes the prior banner. `op`
    /// runs off the main actor.
    private func reauthedWrite<T>(reason: String, op: @Sendable () throws -> T) async -> T? {
        guard !isWriting else { return nil }
        isWriting = true
        purgeNotice = nil
        defer { isWriting = false }
        do {
            try await gate.authorizeWrite(reason: reason)
        } catch let e as VaultAccessError {
            error = e
            return nil
        } catch {
            self.error = .reauthFailed(foldDiagnostic(error))
            return nil
        }
        let result: T
        do {
            result = try await runOffMainActor(op)
        } catch let e as VaultAccessError {
            error = e
            return nil
        } catch {
            self.error = .other(foldDiagnostic(error))
            return nil
        }
        await load()
        return result
    }
}
