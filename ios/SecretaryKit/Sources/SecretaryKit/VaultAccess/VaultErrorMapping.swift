import SecretaryVaultAccess
import os

private let vaultErrorMappingLog = Logger(subsystem: "com.secretary.app", category: "vault-access")

/// Map the uniffi `VaultError` onto the pure `VaultAccessError`. `internal` (not
/// public) so a vault-access mapping is never reused on a non-vault-access path
/// — same discipline as `UniffiVaultDeviceSlotPort.mapVaultError`.
///
/// CRITICAL: `WrongPasswordOrCorrupt` / `WrongMnemonicOrCorrupt` are the core's
/// deliberately-conflated anti-oracle variants. They map 1:1 and must NOT be
/// split into a "wrong credential" vs "corrupt" distinction here.
///
/// `internal` (must be cross-file: both the open port and the session call it),
/// NOT `public`: do not call from non-vault-access paths (e.g. a future sync or
/// save path) — that would funnel a structurally-different `VaultError` through
/// these vault-access typed cases and misattribute the error.
internal func mapVaultAccessError(_ e: VaultError) -> VaultAccessError {
    switch e {
    case .WrongPasswordOrCorrupt:           return .wrongPasswordOrCorrupt
    case .WrongMnemonicOrCorrupt:           return .wrongMnemonicOrCorrupt
    case .InvalidMnemonic(let detail):      return .invalidMnemonic(detail)
    case .VaultMismatch:                    return .vaultMismatch
    case .CorruptVault(let detail):         return .corruptVault(detail)
    case .BlockNotFound(let uuidHex):       return .blockNotFound(uuidHex)
    case .RecordNotFound(let uuidHex):      return .recordNotFound(uuidHex)
    case .InvalidArgument(let detail):      return .invalidArgument(detail)
    case .FolderInvalid(let detail):        return .folderInvalid(detail)
    case .VaultChangedOnDisk:               return .vaultChangedOnDisk
    case .RollbackDetected:                 return .rollbackDetected
    // #753: the open refuses when this device's sync baseline cannot be used.
    // One case for both: the remedy and the copy are the same. Logged because
    // the reset the user is offered next replaces the file, the only evidence.
    case .SyncStateCorrupt(let detail):     return loggedSyncStateUnusable(detail)
    case .SyncStateVaultMismatch:           return loggedSyncStateUnusable("for another vault")
    // Device-secret open failures. `WrongDeviceSecretOrCorrupt` and
    // `DeviceSlotNotFound` both fold into the SAME anti-oracle case: on this
    // path the user-facing action is identical ("the device key couldn't
    // open this vault, use your password"), so distinguishing them would
    // reintroduce an oracle. `DeviceUuidMismatch` is a header/filename-uuid
    // tamper/relabel signal, orthogonal to credentials, so it is surfaced
    // honestly and distinctly as `.corruptVault` (matches the coordinator's
    // `mapSlotErrors`, which treats it as a non-folded `.vault(...)`).
    case .WrongDeviceSecretOrCorrupt:       return .wrongDeviceSecretOrCorrupt
    case .DeviceSlotNotFound:               return .wrongDeviceSecretOrCorrupt
    case .DeviceUuidMismatch(let detail):   return .corruptVault(detail)
    // #374: the open path now promotes crash-residue (`BlockFingerprintMismatch`)
    // out of `CorruptVault` into these two dedicated arms. iOS ships no repair
    // UI yet, so both map back to `.corruptVault` — the same classification the
    // pre-#374 `CorruptVault` fold produced — rather than silently degrading
    // into the generic `default -> .other` bucket.
    case .VaultNeedsRepair(let blockUuidHex):
        return .corruptVault("crash residue in block \(blockUuidHex)")
    case .RepairRejected(let blockUuidHex, let detail):
        return .corruptVault("repair refused for block \(blockUuidHex): \(detail)")
    // Trash-lifecycle races (#4xx trash browser): the block already left
    // trash (restored or purged) between the caller listing it and acting
    // on it. Both fold into `.blockNotFound` — same user-facing action
    // ("this block is no longer in trash, refresh the list") as a plain
    // not-found, and no new VaultAccessError case is warranted.
    case .BlockNotInTrash(let detail):      return .blockNotFound(detail)
    case .BlockPurged(let detail):          return .blockNotFound(detail)
    // #755: the rollback reset takes the per-vault lockfile and writes the
    // state file, so a held lock or a failed write must not read as the
    // generic retry. The payload is the gated rendering, as for `.other`.
    case .SyncInProgress:                   return .syncInProgress
    case .SyncFailed:                       return .syncFailed(diagnosticDetail(e))
    default:
        // The only record of an unmapped arm; `diagnosticDetail` default-denies
        // the unconformed uniffi type, so this logs its case code, not its text.
        vaultErrorMappingLog.error("Unmapped VaultError folded to .other: \(diagnosticDetail(e), privacy: .public)")
        return .other(diagnosticDetail(e))
    }
}

private func loggedSyncStateUnusable(_ reason: String) -> VaultAccessError {
    let mapped = VaultAccessError.syncStateUnusable(reason)
    vaultErrorMappingLog.error("Open refused: \(diagnosticDetail(mapped), privacy: .public)")
    return mapped
}
