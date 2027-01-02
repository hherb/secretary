// Error variant name + detail extractors for VaultError.
//
// The match enumerates every variant of VaultError. If uniffi adds a new case
// the Swift compiler will emit a non-exhaustive-switch error — that's the
// intended tripwire.
//
// Mirrors the Rust variant_name_vault helper in core/tests/conformance_kat_helpers/errors.rs
// and the Kotlin vaultExceptionVariantName in ConformanceErrors.kt.

func vaultErrorName(_ e: VaultError) -> String {
    switch e {
    case .WrongPasswordOrCorrupt: return "WrongPasswordOrCorrupt"
    case .WrongMnemonicOrCorrupt: return "WrongMnemonicOrCorrupt"
    case .InvalidMnemonic: return "InvalidMnemonic"
    case .VaultMismatch: return "VaultMismatch"
    case .CorruptVault: return "CorruptVault"
    case .FolderInvalid: return "FolderInvalid"
    case .BlockNotFound: return "BlockNotFound"
    case .SaveCryptoFailure: return "SaveCryptoFailure"
    case .NotAuthor: return "NotAuthor"
    case .RecipientAlreadyPresent: return "RecipientAlreadyPresent"
    case .RecipientNotPresent: return "RecipientNotPresent"
    case .CannotRevokeOwner: return "CannotRevokeOwner"
    case .MissingRecipientCard: return "MissingRecipientCard"
    case .CardDecodeFailure: return "CardDecodeFailure"
    case .BlockUuidAlreadyLive: return "BlockUuidAlreadyLive"
    case .BlockNotInTrash: return "BlockNotInTrash"
    case .BlockPurged: return "BlockPurged"
    case .InvalidArgument: return "InvalidArgument"
    case .RecordNotFound: return "RecordNotFound"
    case .RecordUuidAlreadyInBlock: return "RecordUuidAlreadyInBlock"
    case .BlockUuidInTrash: return "BlockUuidInTrash"
    case .LiveRecordOmitted: return "LiveRecordOmitted"
    case .ContactAlreadyExists: return "ContactAlreadyExists"
    case .ContactNotFound: return "ContactNotFound"
    case .CannotDeleteOwnerContact: return "CannotDeleteOwnerContact"
    case .SyncStateVaultMismatch: return "SyncStateVaultMismatch"
    case .SyncStateCorrupt: return "SyncStateCorrupt"
    case .SyncEvidenceStale: return "SyncEvidenceStale"
    case .SyncBlockCopyUnavailable: return "SyncBlockCopyUnavailable"
    case .SyncInProgress: return "SyncInProgress"
    case .SyncFailed: return "SyncFailed"
    case .SyncDecisionsIncomplete: return "SyncDecisionsIncomplete"
    case .VaultChangedOnDisk: return "VaultChangedOnDisk"
    case .RollbackDetected: return "RollbackDetected"
    case .DeviceSlotNotFound: return "DeviceSlotNotFound"
    case .WrongDeviceSecretOrCorrupt: return "WrongDeviceSecretOrCorrupt"
    case .DeviceUuidMismatch: return "DeviceUuidMismatch"
    case .VaultFolderNotEmpty: return "VaultFolderNotEmpty"
    case .VaultNeedsRepair: return "VaultNeedsRepair"
    case .RepairRejected: return "RepairRejected"
    }
}

func vaultErrorDetail(_ e: VaultError) -> String? {
    switch e {
    case .InvalidMnemonic(let d): return d
    case .CorruptVault(let d): return d
    case .FolderInvalid(let d): return d
    case .SaveCryptoFailure(let d): return d
    case .CardDecodeFailure(let d): return d
    case .BlockUuidAlreadyLive(let d): return d
    case .BlockNotInTrash(let d): return d
    case .BlockPurged(let d): return d
    case .InvalidArgument(let d): return d
    case .SyncStateCorrupt(let d): return d
    case .SyncFailed(let d): return d
    case .DeviceUuidMismatch(let d): return d
    case .RepairRejected(_, let d): return d
    default: return nil
    }
}
