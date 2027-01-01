import SecretaryVaultAccess

/// Short user-facing message for a sync error. Pure + host-tested, like
/// `settingsErrorMessage`. Exhaustive on purpose: a new `VaultSyncError` case must
/// choose its copy rather than fall back to a debug description of the enum.
///
/// Same anti-oracle discipline as `settingsErrorMessage`: a carried diagnostic
/// string is never interpolated, and `wrongPasswordOrCorrupt` keeps the damage
/// possibility visible.
public func syncErrorMessage(_ e: VaultSyncError) -> String {
    switch e {
    case .wrongPasswordOrCorrupt:
        return "Couldn’t sync: the password was wrong, or the vault may be damaged."
    case .inProgress:
        return "Another sync is already running. Try again in a moment."
    case .stateVaultMismatch:
        return "This device’s sync record belongs to a different vault. " + syncRecordResetHint
    case .stateCorrupt:
        return "This device’s sync record couldn’t be read. " + syncRecordResetHint
    case .evidenceStale:
        return "The vault changed while you were resolving conflicts. Sync again."
    case .blockCopyUnavailable:
        return "Some vault files are still syncing. Try again once they have arrived."
    case .decisionsIncomplete:
        return "Every conflict needs a decision before you apply."
    case .invalidArgument:
        return "Sync couldn’t start because of an invalid request."
    case .failed:
        return "Sync failed. Please try again."
    case .noPendingConflict:
        return "There are no conflicts to apply."
    case .reauthFailed:
        return "Sync wasn’t authorized."
    }
}

/// Nothing rebuilds a damaged sync record by itself; the password open offers the
/// reset (#753).
private let syncRecordResetHint =
    "To reset it, lock the vault, then unlock it with your master password."

/// Shown when a pass comes back `.rollbackRejected`, typically a peer or a cloud
/// re-delivery replaying an old vault. Neutral on cause on purpose: a restored
/// backup produces it too, and the app cannot tell them apart.
public let syncRollbackRejectedMessage =
    "Sync applied nothing: the vault in the folder is older than this device has seen."
