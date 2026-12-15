//! `sync_once` — pure-function reconcile of one vault folder against
//! caller-persisted `SyncState`. C.1.1a extends the C.1 phase 1
//! dispatch to call into [`crate::sync::ingest`] on the Concurrent
//! arm so the returned `SyncOutcome::ConcurrentDetected` carries an
//! authenticated `VaultBundle` for C.1.1b's merge layer.

use std::path::{Path, PathBuf};

use crate::crypto::sig::MlDsa65Public;
use crate::identity::card::ContactCard;
use crate::identity::fingerprint::fingerprint;
use crate::sync::bundle::{compute_manifest_hash, ManifestHash, VaultBundle};
use crate::sync::error::SyncError;
use crate::sync::ingest::{compute_diff_plan, ingest_conflict_copies};
use crate::sync::outcome::{DiffPlan, RollbackEvidence, SyncOutcome};
use crate::sync::state::SyncState;
use crate::unlock::UnlockedIdentity;
use crate::vault::block::VectorClockEntry;
use crate::vault::conflict::{clock_relation, ClockRelation};
use crate::vault::orchestrators::{read_vault_manifest_full, MANIFEST_FILENAME};

/// Reconcile one local vault folder against caller-persisted state.
///
/// See `docs/superpowers/specs/2026-05-17-c1-sync-detection-design.md`
/// (phase 1) and
/// `docs/superpowers/specs/2026-05-18-c1-1a-conflict-copy-ingestion-design.md`
/// (this slice's Concurrent-arm extension).
///
/// Steps:
///   1. Calls `crate::vault::orchestrators::read_vault_manifest_full`
///      with the caller-held `&UnlockedIdentity` to read + verify-and-
///      decrypt the manifest body without re-running Argon2, AND
///      surface the verified owner contact card + raw on-disk envelope
///      bytes (single read; closes the issue #80 TOCTOU window where a
///      concurrent writer could rewrite `manifest.cbor.enc` between
///      the verify-decrypt read and a follow-up hash read).
///   2. Cross-checks the authenticated `manifest.vault_uuid` against
///      `state.vault_uuid`. Mismatch → [`SyncError::VaultUuidMismatch`].
///   3. Computes the [`ClockRelation`] between
///      `state.highest_vector_clock_seen` and the disk manifest's
///      `vector_clock`, then dispatches to the matching
///      [`SyncOutcome`] variant.
///   4. On `Concurrent`, BLAKE3-hashes the envelope bytes from step 1
///      to produce the freshness [`ManifestHash`] (TOCTOU anchor for
///      C.1.1b's commit path), then calls
///      `crate::sync::ingest::ingest_conflict_copies` with the same
///      bytes + the pre-derived owner public keys + IBK to assemble
///      the [`VaultBundle`], and finally computes a [`DiffPlan`] from
///      its diverging blocks.
///
/// `_now_ms` is **currently unused** in C.1 phase 1 + 1a — pass any
/// `u64` (callers conventionally pass `0`). Reserved for C.1.1b's
/// merge timestamps so callers can wire the value through without an
/// API break later.
pub fn sync_once(
    vault_folder: &Path,
    identity: &UnlockedIdentity,
    state: &SyncState,
    _now_ms: u64,
) -> Result<SyncOutcome, SyncError> {
    // Step 1: read + verify + AEAD-decrypt the manifest body via the
    // caller-held UnlockedIdentity, and capture the raw on-disk
    // envelope bytes for the Concurrent-arm freshness hash. A single
    // read keeps the bytes-used-for-verify identical to the bytes-
    // used-for-hash and to the bytes carried in `VaultBundle.canonical`
    // (closes #80). `local_highest_clock = None` so
    // read_vault_manifest_full skips its own §10 check; sync_once does
    // its own ClockRelation dispatch below and surfaces the typed
    // SyncOutcome::RollbackRejected variant instead of
    // VaultError::Rollback.
    let (owner_card, manifest, canonical_envelope_bytes) =
        read_vault_manifest_full(vault_folder, identity, None)?;

    // Step 2: state ↔ authenticated manifest body vault_uuid check.
    if manifest.vault_uuid != state.vault_uuid {
        return Err(SyncError::VaultUuidMismatch {
            state_vault_uuid: state.vault_uuid,
            folder_vault_uuid: manifest.vault_uuid,
        });
    }

    // Step 3: dispatch on the disk vector clock.
    match dispatch(&manifest.vector_clock, state) {
        Some(outcome) => Ok(outcome),
        None => assemble_concurrent_outcome(
            vault_folder,
            identity,
            &owner_card,
            &manifest,
            &canonical_envelope_bytes,
            manifest.vector_clock.clone(),
            state.highest_vector_clock_seen.clone(),
        ),
    }
}

/// Build the `ConcurrentDetected` outcome from the already-read +
/// verified canonical envelope bytes: compute the freshness anchor,
/// derive owner public keys, and invoke
/// [`crate::sync::ingest::ingest_conflict_copies`].
///
/// `canonical_envelope_bytes` is borrowed from [`sync_once`]'s single
/// manifest read — re-reading here would re-open the issue #80 TOCTOU
/// window where the bytes hashed differ from the bytes verified.
/// Factored out for readability — the work isn't independently
/// testable without the same orchestrator-level fixture that
/// integration tests use, so the function stays private to this
/// module.
fn assemble_concurrent_outcome(
    vault_folder: &Path,
    identity: &UnlockedIdentity,
    owner_card: &ContactCard,
    manifest: &crate::vault::Manifest,
    canonical_envelope_bytes: &[u8],
    disk_clock: Vec<VectorClockEntry>,
    local_highest_seen: Vec<VectorClockEntry>,
) -> Result<SyncOutcome, SyncError> {
    let canonical_path: PathBuf = vault_folder.join(MANIFEST_FILENAME);
    let manifest_hash: ManifestHash = compute_manifest_hash(canonical_envelope_bytes);

    let owner_card_bytes = owner_card
        .to_canonical_cbor()
        .map_err(crate::vault::VaultError::from)?;
    let owner_fp = fingerprint(&owner_card_bytes);
    let owner_pq_pk = MlDsa65Public::from_bytes(&owner_card.ml_dsa_65_pk)
        .map_err(|e| SyncError::Vault(crate::vault::VaultError::from(e)))?;

    let bundle: VaultBundle = ingest_conflict_copies(
        vault_folder,
        manifest,
        canonical_envelope_bytes,
        canonical_path,
        owner_fp,
        &owner_card.ed25519_pk,
        &owner_pq_pk,
        &identity.identity_block_key,
    )
    .map_err(|e| SyncError::ConflictCopyScanIoFailed { source: e })?;

    let plan = DiffPlan {
        diverging_blocks: compute_diff_plan(&bundle),
    };

    Ok(SyncOutcome::ConcurrentDetected {
        bundle,
        plan,
        manifest_hash,
        disk_vector_clock: disk_clock,
        local_highest_seen,
    })
}

/// Clock-only dispatch: the three outcomes [`sync_once`] can decide from
/// the vector clocks alone. `None` means the clocks are concurrent, and
/// `sync_once` must build the bundle-carrying `ConcurrentDetected`
/// outcome via [`assemble_concurrent_outcome`].
///
/// Private on purpose (#75): its unit tests live in the `tests` child
/// module, so no `#[doc(hidden)] pub` hook exposes it to downstream
/// crates.
fn dispatch(disk_clock: &[VectorClockEntry], state: &SyncState) -> Option<SyncOutcome> {
    match clock_relation(&state.highest_vector_clock_seen, disk_clock) {
        ClockRelation::Equal => Some(SyncOutcome::NothingToDo),
        ClockRelation::IncomingDominates => Some(SyncOutcome::AppliedAutomatically {
            new_state: SyncState {
                vault_uuid: state.vault_uuid,
                highest_vector_clock_seen: disk_clock.to_vec(),
            },
        }),
        ClockRelation::IncomingDominated => Some(SyncOutcome::RollbackRejected(RollbackEvidence {
            disk_vector_clock: disk_clock.to_vec(),
            local_highest_seen: state.highest_vector_clock_seen.clone(),
        })),
        ClockRelation::Concurrent => None,
    }
}

#[cfg(test)]
mod tests;
