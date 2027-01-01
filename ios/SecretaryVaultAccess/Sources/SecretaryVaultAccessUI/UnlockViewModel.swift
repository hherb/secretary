import Foundation
import Combine
import SecretaryVaultAccess

/// Drives the unlock screen. Holds only the injected port + vault path, so it is
/// fully host-testable. `@MainActor` because it publishes UI state. The CPU-heavy
/// Argon2id open is offloaded off the main actor by the port implementation, so
/// `unlock` only suspends (it does not block) the main actor while the vault opens.
@MainActor
public final class UnlockViewModel: ObservableObject {
    public enum Mode: Equatable { case password, recovery }

    @Published public private(set) var state: UnlockState = .idle
    /// Which credential the next `unlock` uses. Set by the segmented control.
    public var mode: Mode = .password

    private let port: VaultOpenPort
    private let vaultPath: Data

    public init(port: VaultOpenPort, vaultPath: Data) {
        self.port = port
        self.vaultPath = vaultPath
    }

    /// `secret` is the password bytes (`.password`) or normalized phrase bytes
    /// (`.recovery`). The caller owns clearing the Swift-side copy.
    public func unlock(secret: [UInt8]) async {
        state = .busy
        do {
            let session: VaultSession
            switch mode {
            case .password: session = try await port.openWithPassword(vaultPath: vaultPath, password: secret)
            case .recovery: session = try await port.openWithRecovery(vaultPath: vaultPath, phrase: secret)
            }
            state = .unlocked(session)
        } catch let e as VaultAccessError {
            // Only the password path can offer the reset: it needs the master password.
            if mode == .password, let copy = RollbackResetCopy.offered(for: e) {
                state = .rollbackResetPrompt(copy)
            } else {
                state = .failed(e)
            }
        } catch {
            state = .failed(.other(foldDiagnostic(error)))
        }
    }

    /// The user confirmed the rollback prompt: reset this device's sync baseline
    /// and open with `secret` (the master password). A no-op unless the prompt
    /// is showing, so the reset is never reachable without confirmation (#746).
    /// A failure, including a wrong password, lands in `.failed`.
    public func confirmRollbackReset(secret: [UInt8]) async {
        guard case .rollbackResetPrompt = state else { return }
        state = .busy
        do {
            state = .unlocked(try await port.resetSyncStateAndOpen(vaultPath: vaultPath, password: secret))
        } catch let e as VaultAccessError {
            state = .failed(e)
        } catch {
            state = .failed(.other(foldDiagnostic(error)))
        }
    }

    /// The user declined the rollback prompt: back to idle, nothing reset.
    public func cancelRollbackReset() {
        guard case .rollbackResetPrompt = state else { return }
        state = .idle
    }
}

/// Copy for the reset prompt, shared verbatim with desktop and Android: one text
/// per reason an open is refused over this device's sync record.
public struct RollbackResetCopy: Equatable, Sendable {
    public let title: String
    public let body: String

    /// The record is newer than the vault on disk (#746).
    public static let olderVault = RollbackResetCopy(
        title: "This vault looks older than expected",
        body: "This device last saw a newer version of this vault. That can happen after restoring a backup, but it can also mean your storage provider is serving an old copy. Only continue if you restored this vault from a backup or are sure this copy is current.")

    /// The record itself cannot be used (#753).
    public static let damagedRecord = RollbackResetCopy(
        title: "The sync record on this device is damaged",
        body: "This device keeps a record of the newest version of this vault it has seen. That record cannot be used, so the app cannot tell whether your storage provider is serving an old copy. Only continue if you are sure this copy is current.")

    public static let confirm = "Reset and open"
    public static let cancel = "Cancel"

    /// The copy to offer the reset with after a password open failed with
    /// `error`, or nil when the reset would not help.
    static func offered(for error: VaultAccessError) -> RollbackResetCopy? {
        switch error {
        case .rollbackDetected:  return .olderVault
        case .syncStateUnusable: return .damagedRecord
        default:                 return nil
        }
    }
}
