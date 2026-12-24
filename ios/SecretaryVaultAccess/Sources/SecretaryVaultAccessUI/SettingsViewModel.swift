import Combine
import SecretaryVaultAccess

/// Host-testable Settings screen view model. Exposes two editable controls —
/// retention window (days) and re-auth grace (minutes) — validated client-side
/// against the projected FFI bounds. A save routes through the shared re-auth
/// gate (a settings change is a vault write, so it obeys the same gate-integrity
/// invariants as the Trash destructive ops), preserves the two round-tripped
/// fields the UI never edits (`autoLockTimeoutMs` / `requirePasswordBeforeEdits`),
/// and — **strictly after a successful save** — retargets the live gate to the
/// new grace window.
///
/// Security ordering (load-bearing): the save is gated against the CURRENT
/// (pre-save) grace window; the retarget runs only on success. A user at an
/// unlocked-but-unattended session outside the current grace window therefore
/// cannot widen their own grace window to self-authorize the widening — the
/// widening still demands a biometric proof. See `RetargetableReauthGate`.
@MainActor
public final class SettingsViewModel: ObservableObject {
    @Published public private(set) var retentionDays: Int
    @Published public private(set) var graceMinutes: Int
    @Published public private(set) var isWriting = false
    @Published public private(set) var error: VaultAccessError?
    /// Set on a successful save; cleared at the start of any new save. Failures
    /// surface via `error`, not here (a save has no partial-failure state).
    @Published public private(set) var banner: SettingsBanner?
    /// False until the first `load()` lands (its values or its error). The
    /// screens keep Save disabled until then, since the controls still hold the
    /// bounds defaults rather than the persisted settings (#933).
    @Published public private(set) var hasLoaded = false

    private let port: SettingsPort
    private let gate: RetargetableReauthGate
    private let bounds: SettingsBounds
    private var loadGeneration = 0
    /// The last load issued; `save()` waits for it (see there).
    private var pendingLoad: Task<Void, Never>?

    public init(port: SettingsPort, gate: RetargetableReauthGate) {
        self.port = port
        self.gate = gate
        let b = port.settingsBounds()
        self.bounds = b
        self.retentionDays = retentionDaysFromMs(b.retentionDefaultMs)
        self.graceMinutes = graceMinutesFromMs(b.reauthGraceDefaultMs)
    }

    /// Load the persisted settings into the two controls. On a hard read error
    /// (corrupt vault — unreachable for a normally-opened vault) the controls
    /// fall back to the bounds defaults and `error` is surfaced. The two unedited
    /// fields (`autoLockTimeoutMs` / `requirePasswordBeforeEdits`) are NOT cached
    /// here — `save()` re-reads them fresh, so a save can never write back a stale
    /// placeholder (see `save()`). The persisted retention/grace are bridge-clamped
    /// to their valid ranges on read, so the conversions cannot overflow.
    ///
    /// The read runs off the main actor (#933), so loads can overlap: one that a
    /// newer load, or a save's write, has superseded drops its result.
    public func load() async {
        loadGeneration &+= 1
        let generation = loadGeneration
        let task = Task { await self.read(generation: generation) }
        pendingLoad = task
        await task.value
    }

    private func read(generation: Int) async {
        error = nil
        let port = self.port
        do {
            let s = try await runOffMainActor { try port.readSettings() }
            guard generation == loadGeneration else { return }
            retentionDays = clampRetentionDays(retentionDaysFromMs(s.retentionWindowMs), bounds: bounds)
            graceMinutes = clampGraceMinutes(graceMinutesFromMs(s.reauthGraceWindowMs), bounds: bounds)
        } catch let e as VaultAccessError {
            guard generation == loadGeneration else { return }
            error = e
            resetControlsToDefault()
        } catch {
            guard generation == loadGeneration else { return }
            self.error = .other(foldDiagnostic(error))
            resetControlsToDefault()
        }
        hasLoaded = true
    }

    private func resetControlsToDefault() {
        retentionDays = retentionDaysFromMs(bounds.retentionDefaultMs)
        graceMinutes = graceMinutesFromMs(bounds.reauthGraceDefaultMs)
    }

    /// The valid retention-days range (from the projected bounds), for the UI
    /// input's range + hint — one source with the client-side clamp.
    public var retentionDaysRange: ClosedRange<Int> {
        retentionDaysFromMs(bounds.retentionMinMs)...retentionDaysFromMs(bounds.retentionMaxMs)
    }

    /// The valid grace-minutes range (from the projected bounds).
    public var graceMinutesRange: ClosedRange<Int> {
        graceMinutesFromMs(bounds.reauthGraceMinMs)...graceMinutesFromMs(bounds.reauthGraceMaxMs)
    }

    /// Set the retention-days control, clamped to the projected bounds.
    public func setRetentionDays(_ days: Int) {
        retentionDays = clampRetentionDays(days, bounds: bounds)
    }

    /// Set the grace-minutes control, clamped to the projected bounds.
    public func setGraceMinutes(_ minutes: Int) {
        graceMinutes = clampGraceMinutes(minutes, bounds: bounds)
    }

    /// Gated save: re-auth against the current window → re-read the persisted
    /// settings and merge only the two edited fields (retention + grace) onto the
    /// two unedited ones → persist all four → on success retarget the gate to the
    /// new grace window (only when it changed) + show the banner.
    ///
    /// The re-read protects the two *unedited* fields (`autoLockTimeoutMs` /
    /// `requirePasswordBeforeEdits`): they are read fresh here — not carried from
    /// `load()` — so a save can never write a stale/placeholder value (e.g. a save
    /// before `load()` ran, or after a load that threw), which would silently
    /// loosen the auto-lock or force require-password. Re-reading right before the
    /// write also closes the load→save TOCTOU against another client that changed
    /// those fields.
    ///
    /// The two *edited* fields (retention / grace) are WYSIWYG from the bound
    /// controls — whatever value the screen shows is exactly what is written. The
    /// Settings screen's `.onAppear` starts `load()`, and because that read now
    /// runs off the main actor a Save could be issued before it lands (#933). The
    /// screens disable Save until `hasLoaded`, and the VM does not rely on that: a
    /// save first WAITS for the last load issued, because saving earlier would
    /// write the bounds defaults the controls start with over the persisted
    /// values. If that load then failed, or replaced the values the save was
    /// asked to write, the save writes nothing and shows no banner. The values
    /// written are the ones captured at entry, so a load landing mid-save cannot
    /// change them.
    ///
    /// `isWriting` is set before the gate await so a second save during the
    /// biometric prompt is rejected; `banner` and any prior `error` are cleared so
    /// a new save supersedes the prior confirmation and doesn't leave a stale
    /// failure message showing behind the re-auth prompt.
    public func save() async {
        guard !isWriting else { return }
        isWriting = true
        banner = nil
        error = nil
        defer { isWriting = false }

        // What the user committed, captured before any await: a load landing
        // during the save must not change what it writes.
        let wantedRetentionDays = retentionDays, wantedGraceMinutes = graceMinutes
        await pendingLoad?.value
        // The awaited load failed (its controls are now the bounds defaults), or
        // it replaced what the user committed with the persisted values: either
        // way the controls no longer show what the user asked for, so write
        // nothing and claim nothing. The screens disable Save until the first
        // load lands, so this is reachable only through a VM caller.
        guard error == nil,
              retentionDays == wantedRetentionDays, graceMinutes == wantedGraceMinutes else { return }

        // Gate the save against the CURRENT (pre-save) grace window.
        do {
            try await gate.authorizeWrite(reason: "Confirm changing vault settings")
        } catch let e as VaultAccessError {
            error = e
            return                              // refused re-auth ⇒ NO write, NO retarget
        } catch {
            self.error = .reauthFailed(foldDiagnostic(error))
            return
        }

        // Re-read the persisted settings for the two unedited fields; abort if it
        // fails (no write on a read error, so nothing is clobbered).
        let port = self.port
        let current: VaultSettings
        do {
            current = try await runOffMainActor { try port.readSettings() }
        } catch let e as VaultAccessError {
            error = e
            return
        } catch {
            self.error = .other(foldDiagnostic(error))
            return
        }

        let newSettings = VaultSettings(
            autoLockTimeoutMs: current.autoLockTimeoutMs,
            requirePasswordBeforeEdits: current.requirePasswordBeforeEdits,
            reauthGraceWindowMs: msFromGraceMinutes(wantedGraceMinutes),
            retentionWindowMs: msFromRetentionDays(wantedRetentionDays))

        // Persist. On failure, do NOT retarget or banner.
        do {
            try await runOffMainActor { try port.writeSettings(newSettings) }
        } catch let e as VaultAccessError {
            error = e
            return
        } catch {
            self.error = .other(foldDiagnostic(error))
            return
        }
        // A load issued during the save may have read the pre-save values; it
        // must not put them back on screen now, and one that already landed
        // during the awaits above is undone here.
        loadGeneration &+= 1
        retentionDays = wantedRetentionDays
        graceMinutes = wantedGraceMinutes
        hasLoaded = true    // the controls now hold exactly what is persisted

        // SUCCESS — retarget the live gate strictly after the save (so the
        // just-persisted save was evaluated against the pre-save window), but
        // ONLY when the grace window actually changed. `retarget` reseeds the
        // gate's presence to `now`; doing that on a grace-unchanged save (e.g. a
        // retention-only edit) would silently extend the unattended-write window
        // past the anchor of the user's last real authentication — something a
        // normal within-window write never does. Comparing against the re-read
        // `current` (not the pre-load value) keeps this decision honest.
        // (`error` was already cleared at entry and no reached path since set it.)
        if newSettings.reauthGraceWindowMs != current.reauthGraceWindowMs {
            gate.retarget(window: .milliseconds(Int(newSettings.reauthGraceWindowMs)))
        }
        banner = settingsSavedBanner()
    }
}
