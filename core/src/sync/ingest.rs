//! Conflict-copy ingestion for C.1.1a.
//!
//! Cloud-folder sync products (Dropbox, iCloud, Syncthing, …) emit
//! conflict-copy files alongside the canonical manifest and block
//! files when two devices write concurrently. This module enumerates
//! such siblings, authenticates each candidate against the canonical
//! owner identity (1a-D4's five MUST rules), and packages the
//! authenticated set into a [`crate::sync::VaultBundle`] for the
//! C.1.1b merge layer to consume. The manifest half (the five-rule
//! authenticator and the manifest sibling scan) lives in the
//! `manifest_copies` submodule; this file holds the block half.
//!
//! Authentication is the security boundary — filename patterns are
//! NOT trusted (a malicious cloud host can write anything). Files
//! that fail any MUST rule are silently dropped (logged at
//! `tracing::debug!` for diagnostics; not surfaced to the user).
//!
//! See `docs/superpowers/specs/2026-05-18-c1-1a-conflict-copy-ingestion-design.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::crypto::aead::AeadKey;
use crate::crypto::sig::{Ed25519Public, MlDsa65Public};
use crate::identity::fingerprint::Fingerprint;
use crate::sync::bundle::{
    BlockDivergence, BlockEnvelope, ManifestSnapshot, UnusableCause, UnusableFile, VaultBundle,
};
use crate::sync::trash_collision;
use crate::vault::block::VectorClockEntry;
use crate::vault::{
    clock_relation, decode_block_file, verify_block_signature, ClockRelation, Manifest,
};

/// DoS bound for one candidate block envelope. Block files carry
/// AEAD-encrypted record payloads plus a per-recipient KEM wrap
/// table; the 16 MiB ceiling is well above any reasonable single
/// block (record payloads are bounded by the §6 record schema; the
/// recipient table is capped at `u16::MAX` entries). Same rationale
/// as `manifest_copies::MAX_MANIFEST_SIZE` — silent skip pre-decode.
const MAX_BLOCK_FILE_SIZE: usize = 16 * 1024 * 1024;

/// Attempt to decode + authenticate one candidate block envelope
/// against the canonical owner identity. Returns the envelope if ALL
/// THREE block-side MUST rules hold, and otherwise the first rule's
/// [`UnusableCause`].
///
/// Block-side authentication reduces to three MUSTs (vs. five for
/// manifests) — the manifest layer's vault_uuid binding and AEAD
/// decrypt are inherited transitively: a block_uuid only enters the
/// ingestion pipeline because its parent manifest already
/// authenticated and named it as a divergent block. The three
/// block-side rules:
///
///   1. Bytes decode as a `BlockFile` envelope.
///   2. The envelope's `author_fingerprint` matches the canonical
///      vault owner.
///   3. §8 hybrid Ed25519 ∧ ML-DSA-65 signature verifies under the
///      canonical owner's public keys.
///
/// The encrypted body is held verbatim inside [`BlockEnvelope::bytes`]
/// — C.1.1b's `prepare_merge` is responsible for AEAD-decrypting on
/// demand. Pure function — performs no I/O.
pub(crate) fn authenticate_block_envelope(
    candidate_bytes: &[u8],
    candidate_source_path: PathBuf,
    expected_author_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
) -> Result<BlockEnvelope, UnusableCause> {
    // Rule 1: decode envelope.
    let block_file = match decode_block_file(candidate_bytes) {
        Ok(bf) => bf,
        Err(err) => {
            tracing::debug!(
                path = %candidate_source_path.display(),
                error = %err,
                "block conflict-copy rejected: decode failed"
            );
            return Err(UnusableCause::Undecodable);
        }
    };

    // Rule 2: author_fingerprint matches canonical owner.
    if block_file.author_fingerprint != expected_author_fp {
        tracing::debug!(
            path = %candidate_source_path.display(),
            "block conflict-copy rejected: author_fingerprint mismatch"
        );
        return Err(UnusableCause::WrongAuthor);
    }

    // Rule 3: §8 hybrid signature verifies. verify_block_signature
    // returns Err on EITHER Ed25519 or ML-DSA-65 half failing.
    if let Err(err) = verify_block_signature(&block_file, owner_ed25519_pk, owner_ml_dsa_65_pk) {
        tracing::debug!(
            path = %candidate_source_path.display(),
            error = %err,
            "block conflict-copy rejected: hybrid signature verification failed"
        );
        return Err(UnusableCause::BadSignature);
    }

    Ok(BlockEnvelope {
        bytes: candidate_bytes.to_vec(),
        source_path: candidate_source_path,
    })
}

/// For each block_uuid present in the canonical manifest, determine
/// whether any authenticated conflict-copy manifest carries a
/// divergent `vector_clock_summary` for the same block. If yes, read
/// the canonical block envelope, scan + authenticate sibling block
/// files for that block_uuid, and emit a [`BlockDivergence`].
///
/// "Divergent" means [`clock_relation`] returns anything other than
/// [`ClockRelation::Equal`] or [`ClockRelation::IncomingDominated`] —
/// i.e. either the copy strictly dominates (the copy has newer
/// per-device state that the canonical lacks), or the two are
/// concurrent (divergent histories). Non-divergent blocks are absent
/// from the returned map.
///
/// A block a copy lists and the canonical manifest does not is new to this
/// device and diverges too (crypto-design §11.7): its own file is read,
/// authenticated, as the canonical envelope (see `new_blocks`). A block in
/// the merged trash follows its §11.6 outcome, decided from `trashed` (see
/// [`crate::sync::trash_collision`]). A block the trash removes is never
/// read. A block live won for is read if a copy diverges from it or its
/// trashed version holds content the canonical one lacks; one the canonical
/// manifest does not list is read as a new block.
///
/// I/O errors during the canonical-block read are downgraded to a
/// `tracing::warn!` and the block is skipped. `prepare_merge` then
/// refuses the merge with `SyncError::BlockCopyUnavailable`, since every
/// block that diverges by its manifests must be in the plan (#781). I/O
/// errors during sibling enumeration ARE propagated because they
/// indicate a folder-level problem. Each block's first unusable file is
/// recorded in `unusable` (see [`VaultBundle::unusable_files`]).
#[allow(clippy::too_many_arguments)] // independent inputs, as ingest_conflict_copies
pub(crate) fn ingest_block_divergence(
    folder: &Path,
    canonical: &Manifest,
    copies: &[ManifestSnapshot],
    trashed: &BTreeMap<[u8; 16], BlockEnvelope>,
    canonical_owner_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
    unusable: &mut BTreeMap<[u8; 16], UnusableFile>,
) -> Result<BTreeMap<[u8; 16], BlockDivergence>, std::io::Error> {
    let mut out: BTreeMap<[u8; 16], BlockDivergence> = BTreeMap::new();
    let collisions = trash_collision::collisions(canonical, copies, trashed);

    for canonical_entry in &canonical.blocks {
        let block_uuid = canonical_entry.block_uuid;
        if !trash_collision::listed_block_needs_merge(
            canonical_entry,
            canonical,
            copies,
            trashed,
            &collisions,
        ) {
            continue;
        }

        let canonical_block_path = canonical_block_path(folder, &block_uuid);
        let canonical_bytes = match std::fs::read(&canonical_block_path) {
            Ok(b) => b,
            Err(err) => {
                tracing::warn!(
                    path = %canonical_block_path.display(),
                    error = %err,
                    "canonical block file unreadable; skipping divergence ingest for this uuid"
                );
                unusable.entry(block_uuid).or_insert(UnusableFile {
                    path: canonical_block_path,
                    cause: UnusableCause::Read(err.kind()),
                });
                continue;
            }
        };
        let canonical_envelope = BlockEnvelope {
            bytes: canonical_bytes,
            source_path: canonical_block_path,
        };

        let copy_envelopes = read_sibling_envelopes(
            folder,
            &block_uuid,
            canonical_owner_fp,
            owner_ed25519_pk,
            owner_ml_dsa_65_pk,
            unusable,
        )?;

        out.insert(
            block_uuid,
            BlockDivergence {
                canonical_envelope,
                copy_envelopes,
            },
        );
    }

    new_blocks::ingest_new_blocks(
        folder,
        new_blocks::blocks_new_to_canonical(canonical, copies, &collisions),
        canonical_owner_fp,
        owner_ed25519_pk,
        owner_ml_dsa_65_pk,
        &mut out,
        unusable,
    )?;
    Ok(out)
}

/// Whether a copy's version of a block, at `copy_clock`, holds content the
/// canonical version at `canonical_clock` does not: true unless the two
/// clocks are equal or the canonical one dominates. A block diverges iff
/// some copy's version is uncovered, and a merge must read every uncovered
/// version (#781).
#[must_use]
pub(crate) fn copy_version_is_uncovered(
    canonical_clock: &[VectorClockEntry],
    copy_clock: &[VectorClockEntry],
) -> bool {
    !matches!(
        clock_relation(canonical_clock, copy_clock),
        ClockRelation::Equal | ClockRelation::IncomingDominated
    )
}

/// Whether a block `canonical` lists diverges: some copy lists a version of
/// it that [`copy_version_is_uncovered`] by the canonical entry. Decided from
/// the manifests alone, so ingest and `prepare_merge`'s completeness check
/// agree on which blocks a merge must read.
#[must_use]
pub(crate) fn listed_block_diverges(
    canonical_entry: &crate::vault::BlockEntry,
    copies: &[ManifestSnapshot],
) -> bool {
    copies
        .iter()
        .flat_map(|c| c.manifest.blocks.iter())
        .filter(|e| e.block_uuid == canonical_entry.block_uuid)
        .any(|e| {
            copy_version_is_uncovered(
                &canonical_entry.vector_clock_summary,
                &e.vector_clock_summary,
            )
        })
}

/// Extract sorted block UUIDs from the bundle's `diverging_blocks`
/// map — the set of blocks that need merging in C.1.1b's
/// `prepare_merge`. Pure function over the `BTreeMap` keys; the order
/// is already canonical-ascending because `BTreeMap::keys()` iterates
/// in sort order.
#[must_use]
pub(crate) fn compute_diff_plan(bundle: &VaultBundle) -> Vec<[u8; 16]> {
    bundle.diverging_blocks.keys().copied().collect()
}

/// Top-level conflict-copy ingestion: assemble a [`VaultBundle`] from
/// a vault folder plus a canonical (already-authenticated) manifest.
/// Called by [`crate::sync::sync_once`] only on the Concurrent
/// dispatch path. Returns canonical + 0..N authenticated copies +
/// per-block divergence + the trashed files live-vs-trash collisions need
/// (crypto-design §11.6) in one structure.
///
/// All five §1a-D4 MUSTs run inside the manifest-level + block-level
/// authenticators; per-file failures silently drop (spec §1a-D3).
/// I/O errors at the folder-scan level propagate.
///
/// The argument count exceeds the default clippy limit; the
/// `#[allow(clippy::too_many_arguments)]` is justified because every
/// argument is independent pre-derived input (folder, manifest body,
/// envelope bytes, source path, owner fp, owner ed pk, owner pq pk,
/// IBK) and bundling them into an opaque context struct would just
/// move the complexity behind a single import.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ingest_conflict_copies(
    folder: &Path,
    canonical: &Manifest,
    canonical_envelope_bytes: &[u8],
    canonical_source_path: PathBuf,
    canonical_owner_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
    ibk: &AeadKey,
) -> Result<VaultBundle, std::io::Error> {
    let copies = ingest_manifest_copies(
        folder,
        canonical.vault_uuid,
        canonical_owner_fp,
        owner_ed25519_pk,
        owner_ml_dsa_65_pk,
        ibk,
    )?;

    let mut unusable_files = BTreeMap::new();
    let trashed_envelopes = trashed::ingest_trashed_envelopes(
        folder,
        canonical,
        &copies,
        canonical_owner_fp,
        owner_ed25519_pk,
        owner_ml_dsa_65_pk,
        &mut unusable_files,
    )?;
    let diverging_blocks = ingest_block_divergence(
        folder,
        canonical,
        &copies,
        &trashed_envelopes,
        canonical_owner_fp,
        owner_ed25519_pk,
        owner_ml_dsa_65_pk,
        &mut unusable_files,
    )?;

    Ok(VaultBundle {
        canonical: ManifestSnapshot {
            manifest: canonical.clone(),
            raw_envelope_bytes: canonical_envelope_bytes.to_vec(),
            source_path: canonical_source_path,
        },
        copies,
        diverging_blocks,
        trashed_envelopes,
        unusable_files,
    })
}

/// Enumerate sibling files for `blocks/<uuid>.cbor.enc` in `folder`
/// — any file in the blocks subdirectory whose name starts with the
/// hyphenated UUID + `.cbor.enc` and is NOT exactly the canonical
/// filename. Returns sorted by path.
///
/// Reuses [`crate::vault::orchestrators::format_uuid_hyphenated`] +
/// [`crate::vault::orchestrators::BLOCKS_SUBDIR`] so the canonical
/// filename format stays pinned to the same source of truth as
/// `save_block` writes (vault-format.md §1).
///
/// Returns `Ok(Vec::new())` if the blocks subdirectory doesn't exist
/// (a fresh vault with no blocks yet is a legitimate state).
pub(crate) fn enumerate_block_siblings(
    folder: &Path,
    block_uuid: &[u8; 16],
) -> Result<Vec<PathBuf>, std::io::Error> {
    let canonical_stem = crate::vault::orchestrators::format_uuid_hyphenated(block_uuid)
        + crate::vault::orchestrators::BLOCK_FILE_EXTENSION;
    let blocks_dir = folder.join(crate::vault::orchestrators::BLOCKS_SUBDIR);

    if !blocks_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut out: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(&blocks_dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if name == canonical_stem {
            continue;
        }
        if !name.starts_with(&canonical_stem) {
            continue;
        }
        out.push(path);
    }
    out.sort();
    Ok(out)
}

mod block_files;
mod manifest_copies;
mod new_blocks;
mod trashed;
use block_files::{canonical_block_path, read_sibling_envelopes};
pub(crate) use manifest_copies::ingest_manifest_copies;
pub(crate) use new_blocks::blocks_new_to_canonical;

#[cfg(test)]
mod tests;
