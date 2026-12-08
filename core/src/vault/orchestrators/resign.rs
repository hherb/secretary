//! The tick-then-re-sign sequence the manifest writers share: tick a
//! vector clock, then re-sign and atomically write the manifest. Save,
//! trash, restore, purge and repair use both helpers; the re-key engine
//! (`rekey/mod.rs`) ticks with [`tick_clock`] but re-signs inline.

use std::path::Path;

use rand_core::{CryptoRng, RngCore};

use zeroize::Zeroize as _;

use crate::crypto::aead;
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{Ed25519Secret, MlDsa65Secret};
use crate::identity::fingerprint::Fingerprint;
use crate::unlock::bundle::IdentityBundle;

use super::*;
use crate::vault::{io, manifest};
use crate::vault::{Manifest, ManifestFile, ManifestHeader, VaultError, VectorClockEntry};

/// Tick a vector clock for `device_uuid`: increment its existing counter, or
/// insert a new entry at counter 1 if absent. Pure helper shared by both the
/// block-level and manifest-level clocks. The output is left unsorted; the
/// canonical-CBOR encoders sort on emit so in-memory order doesn't matter.
///
/// Returns [`VaultError::ClockOverflow`] if the per-device counter is already
/// at `u64::MAX`. The §10 rollback-resistance check is order-only on
/// per-device counters; a frozen counter would silently break that property
/// (a non-incrementing tick makes two writes look like one and `is_rollback`
/// would declare them "Equal"). Practical reachability is essentially zero
/// (~10¹¹ years at one write/ns) but a typed surface beats a silent freeze.
///
/// `pub(crate)` so [`crate::vault::repair_vault`] can tick the manifest
/// clock after a gated adoption, mirroring every other write path.
pub(crate) fn tick_clock(
    clock: &mut Vec<VectorClockEntry>,
    device_uuid: &[u8; 16],
) -> Result<(), VaultError> {
    if let Some(entry) = clock.iter_mut().find(|e| &e.device_uuid == device_uuid) {
        entry.counter = entry
            .counter
            .checked_add(1)
            .ok_or(VaultError::ClockOverflow {
                device_uuid: *device_uuid,
            })?;
    } else {
        clock.push(VectorClockEntry {
            device_uuid: *device_uuid,
            counter: 1,
        });
    }
    Ok(())
}

/// Re-sign the manifest with the owner's hybrid signing keys and
/// atomically write it — the single source of truth for the
/// security-sensitive re-sign tail shared by [`save_block`],
/// [`trash_block`], [`restore_block`], and
/// [`crate::vault::repair_vault`] (#377).
///
/// The sequence, in order:
/// 1. Rebuild the manifest [`ManifestHeader`] preserving `vault_uuid` and
///    `created_at_ms` from `prev_header`; only `last_mod_ms` advances.
/// 2. Re-wrap the owner Ed25519 secret into a fresh [`Sensitive`] holder
///    and **zeroize the intermediate stack copy** (the move over `[u8; 32]`
///    copies — see CLAUDE.md "Memory hygiene: zeroize discipline").
/// 3. Rebuild the ML-DSA-65 secret, draw a **fresh** AEAD nonce, and
///    hybrid-sign (`sign_manifest` emits both halves of the §8 signature).
/// 4. Encode and [`io::write_atomic`] the manifest under `io_context`.
///
/// Returns the freshly-signed [`ManifestFile`]; the caller swaps it into
/// its in-memory `OpenVault.manifest_file` envelope.
///
/// # Security invariant
///
/// A change to nonce generation, the Ed25519 stack-copy zeroize, the §8
/// hybrid-signature construction, or the atomic-write must land **here**
/// so every mutating orchestrator inherits it in lockstep. A fix applied
/// at only one former call site would silently leave the others weaker —
/// that divergence risk is exactly why this was extracted (#377).
// The manifest re-sign inputs (folder, body, owner identity, IBK, prior
// header, timestamp, author fingerprint, rng, error context) are inherent
// to the operation; bundling them into a struct would only relocate the
// argument list without reducing it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resign_and_write_manifest(
    folder: &Path,
    manifest: &Manifest,
    identity: &IdentityBundle,
    ibk: &aead::AeadKey,
    prev_header: &ManifestHeader,
    last_mod_ms: u64,
    author_fingerprint: Fingerprint,
    rng: &mut (impl RngCore + CryptoRng),
    io_context: &'static str,
) -> Result<ManifestFile, VaultError> {
    // Preserve the on-disk envelope's vault_uuid + created_at_ms; only
    // last_mod_ms moves forward.
    let new_header = ManifestHeader {
        vault_uuid: prev_header.vault_uuid,
        created_at_ms: prev_header.created_at_ms,
        last_mod_ms,
    };

    // Re-wrap the owner Ed25519 secret and zeroize the stack copy.
    let mut ed_sk_bytes = *identity.ed25519_sk.expose();
    let owner_ed_sk: Ed25519Secret = Sensitive::new(ed_sk_bytes);
    ed_sk_bytes.zeroize();
    let owner_pq_sk = MlDsa65Secret::from_bytes(identity.ml_dsa_65_sk.expose())?;

    let aead_nonce = aead::random_nonce(rng);
    let new_manifest_file = manifest::sign_manifest(
        new_header,
        manifest,
        ibk,
        &aead_nonce,
        author_fingerprint,
        &owner_ed_sk,
        &owner_pq_sk,
    )?;
    let manifest_bytes = manifest::encode_manifest_file(&new_manifest_file)?;
    let manifest_path = folder.join(MANIFEST_FILENAME);
    io::write_atomic(&manifest_path, &manifest_bytes).map_err(|e| VaultError::Io {
        context: io_context,
        source: e,
    })?;
    Ok(new_manifest_file)
}
