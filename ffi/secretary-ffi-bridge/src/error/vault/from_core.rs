//! `From<secretary_core::vault::VaultError>` for [`FfiVaultError`]: the
//! generic routing of every core vault error onto the FFI surface. Split out
//! of the parent module (#729) to keep both files under the 500-line
//! threshold. The per-operation mappers live beside each operation
//! (`crate::<op>::orchestration`), not here.

use crate::error::detail;
use crate::error::{FfiUnlockError, FfiVaultError};

impl From<secretary_core::vault::VaultError> for FfiVaultError {
    fn from(e: secretary_core::vault::VaultError) -> Self {
        use secretary_core::unlock::UnlockError as UE;
        use secretary_core::vault::VaultError as VE;

        match e {
            // ADR 0009 (B.2): device unlock errors intercepted before the
            // generic FfiUnlockError delegation, so they surface as typed
            // FfiVaultError variants rather than folding to CorruptVault.
            VE::Unlock(UE::WrongDeviceSecretOrCorrupt) => FfiVaultError::WrongDeviceSecretOrCorrupt,
            VE::Unlock(UE::DeviceUuidMismatch) => FfiVaultError::DeviceUuidMismatch {
                detail: detail::literal("device wrap header UUID does not match the requested device"),
            },
            // All other unlock-class errors delegate to the FfiUnlockError
            // translation logic so the 5 mirrored variants stay drift-free.
            // (MalformedDeviceFile + the structurally-unreachable
            // MalformedDeviceSecret fold to CorruptVault via this path.)
            VE::Unlock(unlock_err) => {
                let intermediate: FfiUnlockError = unlock_err.into();
                intermediate.into()
            }

            // Pre-unlock IO errors → FolderInvalid. The matched ErrorKinds
            // are the foreign-caller-actionable ones (path is wrong, no
            // permission, or it is a file where a directory was expected —
            // `ensure_empty_directory` surfaces the latter as NotADirectory).
            // Any other IO error kind (e.g. interrupted, broken pipe) falls
            // through to CorruptVault since it's neither user-actionable nor
            // data-integrity-clean.
            ref e @ VE::Io { ref source, .. }
                if matches!(
                    source.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::NotADirectory
                ) =>
            {
                FfiVaultError::FolderInvalid {
                    detail: detail::gated(e),
                }
            }

            // Folder-create precondition: the target directory already
            // contains entries. `ensure_empty_directory` is the ONLY core
            // site that manufactures Io { AlreadyExists } (verified: a
            // workspace grep for `ErrorKind::AlreadyExists` under core/src
            // finds no other producer), so routing the kind unconditionally
            // to this dedicated typed variant is sound — it lets
            // `create_vault_in_folder` callers tell "not empty" apart from a
            // wrong path (`FolderInvalid`) and from corruption
            // (`CorruptVault`). INVARIANT: if a future core path ever emits
            // AlreadyExists for an unrelated reason, this arm must be
            // narrowed (it cannot see which op called it). Must precede the
            // generic Io catch-all below.
            VE::Io { source, .. }
                if source.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                FfiVaultError::VaultFolderNotEmpty
            }

            // Block-lookup failure (the manifest does not list this UUID).
            // core::read_block + core::share_block + core::save_block all
            // surface this; folding to CorruptVault would mask a benign
            // "stale UUID" / "trashed block" caller mistake as a data-
            // integrity failure.
            VE::BlockNotFound { block_uuid } => FfiVaultError::BlockNotFound {
                uuid_hex: detail::uuid_hex(&block_uuid),
            },

            // Block-share authorization failure: caller's identity is not
            // the author. Both fingerprints are public material (BLAKE3 of
            // a non-secret contact card); rendering as hex preserves the
            // foreign-side debugging affordance without leaking secrets.
            VE::NotAuthor { expected, got } => FfiVaultError::NotAuthor {
                expected_fingerprint_hex: detail::fingerprint_hex(&expected),
                got_fingerprint_hex: detail::fingerprint_hex(&got),
            },

            // Block-share dedup failure: caller is trying to add a recipient
            // that already has access. Foreign UX: idempotent.
            VE::RecipientAlreadyPresent => FfiVaultError::RecipientAlreadyPresent,

            // Revoke precondition: caller asked to revoke a recipient that is
            // not on the block. Mirrors `RecipientAlreadyPresent`; surfaced by
            // the revoke path.
            VE::RecipientNotPresent => FfiVaultError::RecipientNotPresent,

            // Revoke precondition: caller asked to revoke the block owner,
            // who is always a recipient and must remain one. Surfaced by
            // the revoke path.
            VE::CannotRevokeOwner => FfiVaultError::CannotRevokeOwner,

            // Block-share input shape failure: caller's
            // `existing_recipient_cards` did not cover every recipient on
            // disk. The caller can recover by fetching the missing card
            // (e.g. from their contacts dir) and retrying. The core
            // variant's field is `fingerprint`; the FFI variant adds the
            // `recipient_` prefix for clarity at the foreign-API boundary.
            VE::MissingRecipientCard { fingerprint } => FfiVaultError::MissingRecipientCard {
                recipient_fingerprint_hex: detail::fingerprint_hex(&fingerprint),
            },

            // trash/restore precondition: caller asked to restore a UUID
            // that is currently live. Typed surface so the foreign caller
            // can recover by trashing the live copy first. Hex-encoded
            // for parity with `BlockNotFound { uuid_hex }`.
            VE::BlockUuidAlreadyLive { block_uuid } => FfiVaultError::BlockUuidAlreadyLive {
                detail: detail::uuid_hex(&block_uuid),
            },

            // save precondition (#771): the uuid of a new block is in the
            // trash. Typed so the caller can restore it or mint another.
            VE::BlockUuidInTrash { block_uuid } => FfiVaultError::BlockUuidInTrash {
                uuid_hex: detail::uuid_hex(&block_uuid),
            },

            // trash/restore precondition: caller asked to restore a UUID
            // that isn't in the trash. Typed surface so foreign callers
            // can distinguish "already restored" from "data corruption".
            // Hex-encoded for parity with `BlockNotFound { uuid_hex }`.
            VE::BlockNotInTrash { block_uuid } => FfiVaultError::BlockNotInTrash {
                detail: detail::uuid_hex(&block_uuid),
            },

            // restore_block: the trashed file failed hybrid sig / AEAD
            // verification — exactly the "data on disk doesn't match what
            // we signed" contract, so fold to CorruptVault. Rendered via
            // core's own Display (#480), whose `{block_uuid:?}` is a Debug
            // byte array — deliberately NOT the hex parity of
            // `BlockNotFound { uuid_hex }`.
            e @ VE::RestoreVerificationFailed { .. } => FfiVaultError::CorruptVault {
                detail: detail::gated(&e),
            },

            // restore_block (#205): the file whose suffix equals the signed
            // tombstoned_at_ms is absent — a signed-data ↔ on-disk-bytes
            // integrity failure, folded to CorruptVault exactly like
            // RestoreVerificationFailed (no dedicated FFI variant; the §13
            // anti-oracle policy conflates integrity failures here).
            e @ VE::RestoreTargetMissing { .. } => FfiVaultError::CorruptVault {
                detail: detail::gated(&e),
            },

            // #399: the block's TrashEntry is marked purged. This is
            // NOT an integrity failure like RestoreVerificationFailed /
            // RestoreTargetMissing above — it's an expected, intentional
            // state (the ciphertext was deliberately purged) — so it gets
            // its own typed variant rather than folding to CorruptVault.
            // NOTE: this arm is currently dead code — the restore FFI path
            // routes through `map_core_vault_error_restore` in
            // `restore::orchestration`, not this generic `From` impl
            // — but it's mapped correctly here for exhaustiveness
            // and any future caller of this generic conversion.
            VE::BlockPurged { block_uuid } => FfiVaultError::BlockPurged {
                detail: detail::uuid_hex(&block_uuid),
            },

            // ADR 0009 (B.2): promoted to its own variant (was a CorruptVault
            // fold in B.1 before the device-slot FFI surface existed).
            VE::DeviceSlotNotFound => FfiVaultError::DeviceSlotNotFound,

            // #101: a manifest writer found the on-disk manifest is no longer
            // the envelope this session loaded, and refused before writing.
            VE::ManifestChangedOnDisk => FfiVaultError::VaultChangedOnDisk,

            // #350/#374: open_vault detected crash residue — an on-disk
            // block whose bytes do not BLAKE3-hash to the manifest's
            // committed fingerprint. Promoted OUT of the CorruptVault fold
            // into a dedicated, actionable variant: `repair_vault` may be
            // able to adopt this block, so the foreign side needs a typed
            // signal to offer "Repair now?" rather than a generic
            // corruption message.
            VE::BlockFingerprintMismatch { block_uuid, .. } => FfiVaultError::VaultNeedsRepair {
                block_uuid_hex: detail::uuid_hyphenated(&block_uuid),
            },

            // #350/#374: repair_vault was attempted and refused to adopt a
            // block (fail-closed gate failure — hybrid verify, header
            // binding, clock freshness, or recipient-widening guard).
            // Promoted OUT of the CorruptVault fold so the foreign side can
            // surface `detail` instead of a generic corruption message.
            //
            // #500: `detail` was field-init SHORTHAND until the `Detail`
            // newtype landed — a shape rule E3 cannot see at all. It now goes
            // through a sanctioned constructor that takes the WHOLE core error
            // and destructures it inside `detail.rs`. What the COMPILER
            // enforces is narrower than an earlier version of this comment
            // claimed (#515 I6): that the argument is a `&VaultError`. WHICH
            // rendering comes out is decided by the runtime match inside
            // `detail::repair_rejection`, whose fallback arm renders the
            // whole `Display` — so "core's own E1-reviewed `RepairRejected`
            // payload" remains a REVIEW claim about that function, resting
            // on allowlist Section 3's `vault/mod.rs — RepairRejected` row.
            // Binding by `ref` keeps
            // `e` whole for that call, mirroring the `VE::Io` arm above.
            ref e @ VE::RepairRejected {
                ref block_uuid, ..
            } => FfiVaultError::RepairRejected {
                block_uuid_hex: detail::uuid_hyphenated(block_uuid),
                detail: detail::repair_rejection(e),
            },

            // Post-unlock integrity / structural failures and IO kinds the
            // guarded `Io` arm above did not catch: fold to `CorruptVault`.
            // These cannot leak unlock-secret information (the IBK was
            // already recovered when they fire).
            //
            // Listed explicitly (no `_ =>` catchall) so adding a new
            // `core::VaultError` variant becomes a *compile* error here
            // rather than a silent fold to `CorruptVault` — issue #40 made
            // this drift surface explicit. Any future variant must make a
            // deliberate routing decision (typed FFI variant, fold to
            // CorruptVault, or fold to a new bucket); the compiler refuses
            // to let it slip through unnoticed.
            e @ (VE::Io { .. }
            | VE::Record(_)
            | VE::Block(_)
            | VE::Manifest(_)
            | VE::Conflict(_)
            | VE::Rollback { .. }
            | VE::Card(_)
            | VE::Sig(_)
            | VE::OwnerUuidMismatch { .. }
            | VE::ManifestAuthorMismatch
            // VL-1: the on-disk owner card's public keys do not match the
            // AEAD-authenticated identity bundle — a substituted owner card
            // in the (attacker-writable) vault folder. "Data on disk doesn't
            // match what we authenticated" → fold to CorruptVault.
            | VE::OwnerCardKeyMismatch
            | VE::ManifestVaultUuidMismatch { .. }
            | VE::KdfParamsMismatch
            | VE::ClockOverflow { .. }
            // #359: a substituted contact card whose contact_uuid doesn't
            // match the path key it's being persisted under — "data doesn't
            // match what we'd sign/trust" → fold to CorruptVault.
            | VE::ContactCardUuidMismatch { .. }
            // #350: block file absent from blocks/ — "data on disk doesn't
            // match what we signed/expect" semantics like
            // RestoreVerificationFailed → fold to CorruptVault. NOT
            // repairable by repair_vault (it cannot invent bytes), so unlike
            // BlockFingerprintMismatch this stays folded.
            | VE::BlockFileMissing { .. }) => FfiVaultError::CorruptVault {
                detail: detail::gated(&e),
            },
        }
    }
}
