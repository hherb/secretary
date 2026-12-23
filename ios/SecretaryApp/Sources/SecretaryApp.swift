import SwiftUI
import os
import SecretaryKit
import SecretaryDeviceUnlock
import SecretaryVaultAccess
import SecretaryVaultAccessUI

/// App-level breadcrumbs for the best-effort sync wiring (folder watcher start +
/// sync-state-dir resolution). Both paths degrade gracefully rather than failing
/// the unlock, so a log line is the only signal that detection went advisory-blind.
private let appLog = Logger(subsystem: "com.secretary.app", category: "sync-wiring")

@main
struct SecretaryApp: App {
    init() {
        // #746: before any open, so the bridge's rollback check reads the
        // baseline this app's sync writes. A failure leaves the bridge on its
        // `dirs` default, which is the same Application Support path.
        do {
            try installPlatformSyncStateDir()
        } catch {
            appLog.error("sync state dir not installed: \(diagnosticDetail(error), privacy: .public)")
        }
    }

    var body: some Scene {
        WindowGroup { RootView() }
    }
}

/// Routes `select → unlock → browse`. A user-selected vault's security scope is
/// held by the `ScopedVaultPath` for the whole session (lazy block reads) and
/// released on lock/background, which returns to the selection screen showing the
/// still-remembered vault (one tap re-opens — no re-pick). The demo vault reuses
/// the same unlock/browse flow with a no-op scope over its staged path.
private struct RootView: View {
    private enum Route {
        case select
        case create
        case unlock(ScopedVaultPath)
        case browse(VaultBrowseViewModel, VaultSyncViewModel, ChangeDetectionMonitor, ScopedVaultPath)
    }

    /// One shared location store backs BOTH the selection VM and the create
    /// wizard's provisioning VM, so a vault created in the wizard is visible to
    /// `selectionVM.loadPersisted()` immediately after `onCreated`.
    private let store: BookmarkVaultLocationStore
    @StateObject private var selectionVM: VaultSelectionViewModel
    @State private var route: Route = .select
    /// Parent-owned so it resets cleanly on `.unlock` route entry rather than
    /// carrying over from a previous attempt (Android #342-safe shape).
    @State private var biometricUnlockError: String?
    /// Parent-owned + reset on `.unlock` route entry for the same #342-safe
    /// reason as `biometricUnlockError` — a `@State` local to `UnlockScreen`
    /// would risk carrying a prior vault's checkbox choice forward.
    @State private var rememberDevice = false
    /// Whether this device is enrolled for biometric unlock, computed ONCE at
    /// `.unlock` route entry rather than in `body`. `isEnrolled` does a Keychain
    /// `metadata.load()` + a Secure-Enclave query, so evaluating it on every
    /// SwiftUI re-render would block the main actor on two device reads per frame.
    /// Enrollment can only change via "Remember this device" (which arms on the
    /// NEXT unlock anyway), so a route-entry snapshot is exact.
    @State private var biometricEnrolled = false
    @Environment(\.scenePhase) private var scenePhase

    init() {
        let store = BookmarkVaultLocationStore()
        self.store = store
        _selectionVM = StateObject(
            wrappedValue: VaultSelectionViewModel(store: store,
                                                  probe: FileManagerVaultShapeProbe()))
    }

    var body: some View {
        ZStack {
            Group {
                switch route {
                case .select:
                    VaultSelectionScreen(
                        viewModel: selectionVM,
                        onOpen: { scoped in
                            biometricUnlockError = nil          // reset on route entry
                            rememberDevice = false               // reset on route entry (#342-safe)
                            // Per-vault snapshot: only true when THIS vault is enrolled (#347).
                            biometricEnrolled = makePerVaultDeviceUnlock(vaultPath: scoped.pathData)
                                .coordinator.isEnrolled
                            route = .unlock(scoped)
                        },
                        onOpenDemo: { try openDemo() },
                        onCreateNew: { route = .create })
                case .create:
                    CreateVaultWizardView(
                        viewModel: VaultProvisioningViewModel(
                            createPort: UniffiVaultCreatePort(), store: store),
                        onCreated: { _ in
                            // `loadPersisted()` early-returns while the selection VM
                            // is `.unavailable`, so it would NOT surface the new
                            // vault from that state. This is safe only because the
                            // Create entry point lives exclusively in the `.empty`
                            // selectSection (unreachable from `.unavailable` without
                            // `chooseDifferent()` → `.empty` first). If a future
                            // change adds a Create button to another section, surface
                            // the location directly instead of relying on this.
                            selectionVM.loadPersisted()          // pick up the new location
                            route = .select                      // back to select → "Open" → unlock
                        },
                        onCancel: { route = .select })
                case .unlock(let scoped):
                    let coordinator = makePerVaultDeviceUnlock(vaultPath: scoped.pathData).coordinator
                    UnlockScreen(
                        viewModel: UnlockViewModel(port: UniffiVaultOpenPort(),
                                                   vaultPath: scoped.pathData),
                        biometricEnrolled: biometricEnrolled,   // route-entry snapshot (no per-render Keychain read)
                        biometricError: $biometricUnlockError,
                        rememberDevice: $rememberDevice,
                        onBiometricUnlock: {
                            biometricUnlockError = nil
                            Task {
                                let result = await DeviceUnlockOpen.open(
                                    coordinator: coordinator,
                                    openPort: UniffiVaultOpenPort(),
                                    vaultPath: scoped.pathData,
                                    reason: "Unlock your Secretary vault")
                                await handleBiometricResult(result, scoped: scoped)
                            }
                        },
                        onUnlocked: { session, password in
                            if rememberDevice, let password {
                                // Enroll runs a second Argon2id password-open
                                // (addDeviceSlot) — offload off the main actor so
                                // the `.browse` route transition below is never
                                // blocked on it. Best-effort/non-fatal: the
                                // password open already succeeded, and by the
                                // time this completes `UnlockScreen` has usually
                                // already navigated away, so `appLog.error` (not
                                // `biometricUnlockError`) is the diagnostic that
                                // actually gets seen. Capture VALUES (not
                                // `session`/`scoped`) into the task: coordinator
                                // is `Sendable`, `vaultPath`/`vaultId`/`password`
                                // are `Data`/`String`/`[UInt8]`, all `Sendable`.
                                let coordinator = makePerVaultDeviceUnlock(vaultPath: scoped.pathData).coordinator
                                let vaultPath = scoped.pathData
                                let vaultId = session.vaultUuidHex
                                Task {
                                    do {
                                        // `runOffMainActor` (SecretaryKit) is
                                        // module-internal, so the app target
                                        // inlines the same suspend-not-block
                                        // pattern: hop the synchronous, CPU-bound
                                        // enroll onto a background queue via
                                        // `withCheckedThrowingContinuation`
                                        // rather than calling it directly on
                                        // this `Task`'s (still cooperative-pool)
                                        // context.
                                        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                                            DispatchQueue.global(qos: .userInitiated).async {
                                                var password = password
                                                // Best-effort wipe of our copy once
                                                // enroll has consumed it (#453). Genuine
                                                // best-effort, NOT a guarantee: this
                                                // buffer COW-shares with the captured
                                                // `password` constant, so while that
                                                // share is live `zeroize` COW-copies and
                                                // clears only a throwaway — it bites the
                                                // real bytes only in the window where this
                                                // task uniquely owns them (see
                                                // `testZeroizeOnlyClearsAUniquelyOwnedBuffer`).
                                                // The SwiftUI String source and the
                                                // FFI-crossing bytes (zeroized Rust-side)
                                                // are out of reach regardless — Swift
                                                // value semantics preclude a full wipe.
                                                // Local `var` inside this `@Sendable`
                                                // closure — no mutable capture across
                                                // domains.
                                                defer { zeroize(&password) }
                                                do {
                                                    try coordinator.enroll(
                                                        vaultPath: vaultPath,
                                                        vaultId: vaultId,
                                                        password: password)
                                                    continuation.resume()
                                                } catch {
                                                    continuation.resume(throwing: error)
                                                }
                                            }
                                        }
                                    } catch {
                                        appLog.error("device enroll failed: \(diagnosticDetail(error), privacy: .public)")
                                        await MainActor.run {
                                            biometricUnlockError = "Couldn’t enable biometric unlock. You can try again later."
                                        }
                                    }
                                }
                            }
                            let gate = makeRetargetableReauthGate(
                                session: session, vaultPath: scoped.pathData,
                                biometricUnlock: false)   // password open: initialAuthAt nil (#284)
                            enterBrowse(session: session, gate: gate, scoped: scoped)
                        })
                case .browse(let browseModel, let syncVM, let monitor, let scoped):
                    VaultBrowseScreen(
                        viewModel: browseModel, syncModel: syncVM,
                        // Built here because RootView holds the ScopedVaultPath;
                        // VaultBrowseScreen has no vault path. Construction is cheap
                        // — no Keychain I/O until isEnrolled is read or a revocation
                        // runs — so building it per body evaluation is fine.
                        deviceSlotPort: CoordinatorDeviceSlotPort(
                            coordinator: makePerVaultDeviceUnlock(vaultPath: scoped.pathData).coordinator,
                            vaultPath: scoped.pathData),
                        // Same lock sequence as the scenePhase == .background handler
                        // below; monitor.stop() is covered by the .onDisappear. The
                        // revocation removes devices/<uuid>.wrap from the security-scoped
                        // vault folder and completes (await) before scoped.end() here.
                        onLock: {
                            let wiping = browseModel.lock()
                            Task { await wiping.value; scoped.end() }
                            route = .select
                        })
                        .onDisappear { monitor.stop() }
                }
            }
            // Privacy cover for the app-switcher snapshot. iOS renders the snapshot
            // at the `.inactive` transition (BEFORE `.background`), so secret content
            // on screen — most acutely the create wizard's 24-word recovery phrase,
            // but also browse-screen reveals — would otherwise be captured. An opaque
            // cover whenever the scene is not `.active` keeps the snapshot blank. The
            // cover lifts on return to `.active`, and the create wizard resumes where
            // it was, after a brief interruption or a full `.background` alike (#224).
            if scenePhase != .active {
                PrivacyCover()
            }
        }
        // Lock on background: wipe + drop reveals, release the held scope, and
        // return to the selection screen (which still shows the remembered vault).
        .onChange(of: scenePhase) { _, phase in
            guard phase == .background else { return }
            switch route {
            case .browse(let browseModel, _, let monitor, let scoped):
                monitor.stop()
                // End the folder scope only once the wipe has run: the wipe waits
                // for the session lock, so an in-flight write finishes with folder
                // access instead of failing halfway (#736).
                let wiping = browseModel.lock()
                Task { await wiping.value; scoped.end() }
                route = .select
            case .unlock(let scoped):
                scoped.end()
                route = .select
            case .create, .select:
                // The create wizard survives backgrounding, recovery-phrase step
                // included (#224, operator decision 2026-12-17): the user may leave
                // to fetch pen and paper, the new vault holds no secrets yet, and
                // `create()` has already persisted it, so dropping the phrase here
                // would lose it for good. `PrivacyCover` still blanks the
                // app-switcher snapshot; the phrase is scrubbed on acknowledge,
                // cancel and the view model's `deinit`.
                break
            }
        }
    }

    /// Stage + open the bundled golden vault behind an explicit opt-in. The demo
    /// path is in-sandbox, so its `ScopedVaultPath` holds no real scope (no-op end).
    /// A staging failure is rethrown so `VaultSelectionScreen` surfaces it in its
    /// Error section — the button never silently no-ops.
    private func openDemo() throws {
        let url = try AppVaultProvisioning.stageGoldenVault()
        let scoped = ScopedVaultPath(pathData: Data(url.path.utf8), onEnd: {})
        biometricUnlockError = nil          // reset on route entry
        rememberDevice = false               // reset on route entry (#342-safe)
        biometricEnrolled = makePerVaultDeviceUnlock(vaultPath: scoped.pathData)
            .coordinator.isEnrolled  // per-vault snapshot (#347)
        route = .unlock(scoped)
    }

    /// Routes a biometric open to `.browse` with the gate `DeviceUnlockOpen`
    /// already seeded at the unlock instant (#284). Sync needs no password (#101),
    /// so this path syncs at unlock exactly like the password one.
    @MainActor
    private func handleBiometricResult(_ result: DeviceUnlockOpenResult,
                                       scoped: ScopedVaultPath) async {
        switch result {
        case .cancelled:
            return                                   // stay on Unlock, quietly (#341)
        case .failed(let message):
            biometricUnlockError = message           // surface typed message (#341)
        case .opened(let session, let gate):
            enterBrowse(session: session, gate: gate, scoped: scoped)
        }
    }

    /// Shared by both unlock paths: build the browse VM, then sync + monitor with
    /// the SAME gate (so "Sync now" / Apply share the writers' grace window) and a
    /// reload hook, start the watcher, run sync-at-unlock (never gated), and route
    /// to `.browse`.
    @MainActor
    private func enterBrowse(session: VaultSession, gate: WriteReauthGate,
                             scoped: ScopedVaultPath) {
        let folder = URL(fileURLWithPath: String(decoding: scoped.pathData, as: UTF8.self))
        // App-sandbox dir creation effectively never fails; if it does, fall back to
        // an (ephemeral) temp dir so unlock still proceeds — sync state just won't
        // persist across launches.
        let stateDir: URL
        do {
            stateDir = try defaultSyncStateDir()
        } catch {
            stateDir = FileManager.default.temporaryDirectory
            appLog.error("sync state dir unavailable, using temp: \(diagnosticDetail(error), privacy: .public)")
        }
        let browseVM = VaultBrowseViewModel(session: session, gate: gate,
                                            trashPort: session as? TrashPort,
                                            settingsPort: session as? SettingsPort)
        // Strong capture is fine: the browse VM never references the sync VM.
        let (syncVM, monitor) = makeVaultSync(
            session: session, folder: folder, stateDir: stateDir, gate: gate,
            onVaultChanged: { Task { await browseVM.sessionRefreshed() } })
        // A failed watcher start leaves detection advisory-blind (the badge falls
        // back to manual "Sync now"); not fatal.
        do {
            try monitor.start()
        } catch {
            appLog.error("folder-change monitor failed to start: \(diagnosticDetail(error), privacy: .public)")
        }
        Task { await syncVM.syncAtUnlock() }
        route = .browse(browseVM, syncVM, monitor, scoped)
    }
}

/// Opaque full-screen cover shown whenever the scene is not `.active`, so the
/// iOS app-switcher snapshot never captures on-screen secret content (recovery
/// phrase, revealed fields). Deliberately content-free — just the app chrome.
private struct PrivacyCover: View {
    var body: some View {
        ZStack {
            SecretaryPalette.background.ignoresSafeArea()
            VStack(spacing: 14) {
                SecretaryBrandMark(size: 68)
                Text("Secretary")
                    .font(.headline)
                    .foregroundStyle(SecretaryPalette.primary)
            }
        }
    }
}
