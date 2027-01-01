package org.secretary.browse

import org.secretary.diagnostics.diagnosticDetail
import uniffi.secretary.BlockSummary
import uniffi.secretary.VaultException

/**
 * Pure `VaultException` → [VaultBrowseError] mapper for the open/read path. Maps only the
 * open-relevant arms; every other arm folds into [VaultBrowseError.Failed] carrying the variant
 * name (mirrors `:kit`'s `mapVaultSyncError` else-fold).
 *
 * [VaultException.WrongPasswordOrCorrupt] stays conflated per the threat model (§13) — do NOT split.
 *
 * MAINTAINER WARNING: the `else` fold silently swallows any FUTURE open-relevant arm into
 * [VaultBrowseError.Failed] (the `when` is non-exhaustive by design over a ~30-arm sealed type). If
 * the open/read FFI surface gains a new arm, add an explicit branch above `else` and a matching
 * [VaultBrowseError] case. The Kotlin compiler will not flag it.
 */
internal fun mapVaultBrowseError(e: VaultException): VaultBrowseError = when (e) {
    is VaultException.WrongPasswordOrCorrupt -> VaultBrowseError.WrongPasswordOrCorrupt
    is VaultException.VaultMismatch -> VaultBrowseError.VaultMismatch
    is VaultException.CorruptVault -> VaultBrowseError.CorruptVault(e.detail)
    is VaultException.FolderInvalid -> VaultBrowseError.FolderInvalid(e.detail)
    is VaultException.VaultChangedOnDisk -> VaultBrowseError.VaultChangedOnDisk
    is VaultException.RollbackDetected -> VaultBrowseError.RollbackDetected
    // #753: the open refuses when this device's sync baseline cannot be used. One domain arm for
    // both: the remedy and the copy are the same.
    is VaultException.SyncStateCorrupt -> VaultBrowseError.SyncStateUnusable(e.detail)
    is VaultException.SyncStateVaultMismatch -> VaultBrowseError.SyncStateUnusable("for another vault")
    is VaultException.BlockNotFound -> VaultBrowseError.BlockNotFound(e.uuidHex)
    is VaultException.InvalidArgument -> VaultBrowseError.InvalidArgument(e.detail)
    is VaultException.RecordNotFound -> VaultBrowseError.RecordNotFound(e.uuidHex)
    is VaultException.SaveCryptoFailure -> VaultBrowseError.SaveCryptoFailure(e.detail)
    is VaultException.WrongMnemonicOrCorrupt -> VaultBrowseError.WrongRecoveryOrCorrupt
    is VaultException.InvalidMnemonic -> VaultBrowseError.InvalidRecoveryPhrase(e.detail)
    is VaultException.WrongDeviceSecretOrCorrupt -> VaultBrowseError.WrongDeviceSecretOrCorrupt
    is VaultException.DeviceSlotNotFound -> VaultBrowseError.DeviceSlotNotFound
    is VaultException.DeviceUuidMismatch -> VaultBrowseError.DeviceUuidMismatch(e.detail)
    // #374: the open path now promotes crash-residue (`BlockFingerprintMismatch`)
    // out of `CorruptVault` into these two dedicated arms. Android ships no
    // repair UI yet, so both map back to `CorruptVault` — the same domain
    // classification the pre-#374 `CorruptVault` fold produced — rather than
    // silently degrading into the generic `else -> Failed` bucket (per this
    // file's MAINTAINER WARNING: a new open-relevant arm gets an explicit branch).
    is VaultException.VaultNeedsRepair ->
        VaultBrowseError.CorruptVault("crash residue in block ${e.blockUuidHex}")
    is VaultException.RepairRejected ->
        VaultBrowseError.CorruptVault("repair refused for block ${e.blockUuidHex}: ${e.detail}")
    // Trash ops: no live/trashed block for this UUID (already restored, purged, or never trashed).
    // Fold both to the existing BlockNotFound surface — no new VaultBrowseError variant (parity with
    // iOS mapping BlockNotInTrash/BlockPurged -> .blockNotFound). e.detail is a free-text identifier.
    is VaultException.BlockNotInTrash -> VaultBrowseError.BlockNotFound(e.detail)
    is VaultException.BlockPurged -> VaultBrowseError.BlockNotFound(e.detail)
    // #755: the rollback reset takes the per-vault lockfile and writes the state file, so a held
    // lock or a failed write must not read as the generic retry. The payload is gated like Failed's.
    is VaultException.SyncInProgress -> VaultBrowseError.SyncInProgress
    is VaultException.SyncFailed -> VaultBrowseError.SyncFailed(diagnosticDetail(e))
    else -> VaultBrowseError.Failed(diagnosticDetail(e))
}

/** Pure uniffi `BlockSummary` → [BlockSummaryView] (metadata only; recipient list dropped). */
internal fun mapBlockSummary(s: BlockSummary): BlockSummaryView =
    BlockSummaryView(
        uuid = s.blockUuid,
        name = s.blockName,
        createdAtMs = s.createdAtMs,
        lastModifiedMs = s.lastModifiedMs,
        isAppSettingsBlock = s.isAppSettingsBlock,
    )
