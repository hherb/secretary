//! The merge layer's error type and its lift into `VaultError`.

/// Errors emitted by [`merge_block`](super::merge_block). A typed surface
/// so callers can pattern-match on the failure mode rather than parsing
/// strings.
#[derive(Debug, thiserror::Error)]
pub enum ConflictError {
    /// [`merge_block`](super::merge_block) called with two blocks whose
    /// `block_uuid` fields differ. Per `docs/crypto-design.md` §11.2 a
    /// `block_uuid` mismatch is a programmer error (callers should iterate
    /// the manifest's `BlockEntry` table by UUID and only call merge_block
    /// on matching UUIDs), not a mergeable conflict.
    #[error("block_uuid mismatch: local has {local:?}, remote has {remote:?}")]
    BlockUuidMismatch { local: [u8; 16], remote: [u8; 16] },
    /// A vector-clock per-device counter would overflow `u64::MAX` when
    /// the merging device's component is incremented. Mirror of
    /// [`super::super::VaultError::ClockOverflow`] so the merge primitive can
    /// stay layer-typed without depending on `VaultError`. Practical
    /// reachability is ~10¹¹ years at one merge per nanosecond; the
    /// typed surface keeps the invariant explicit.
    #[error("vector-clock overflow on device {device_uuid:?}")]
    ClockOverflow { device_uuid: [u8; 16] },
}

/// Lift a merge-layer error into [`super::super::VaultError`], keeping a clock
/// overflow as the one typed `ClockOverflow` every write path reports.
pub(crate) fn conflict_to_vault_error(e: ConflictError) -> super::super::VaultError {
    match e {
        ConflictError::ClockOverflow { device_uuid } => {
            super::super::VaultError::ClockOverflow { device_uuid }
        }
        other => super::super::VaultError::Conflict(other),
    }
}
