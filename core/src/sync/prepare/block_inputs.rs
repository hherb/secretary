//! Per-block inputs to [`super::prepare_merge`]'s fold: the reader keys,
//! envelope decryption, and the pairing of a copy envelope with its
//! manifest's block clock (moved verbatim from `prepare.rs`, #777).

use std::path::Path;

use zeroize::Zeroize;

use crate::crypto::hash::hash as blake3_hash;
use crate::crypto::kem::{MlKem768Secret, X25519Secret};
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::MlDsa65Public;
use crate::identity::fingerprint::fingerprint;
use crate::sync::bundle::ManifestSnapshot;
use crate::sync::error::SyncError;
use crate::unlock::UnlockedIdentity;
use crate::vault::block::{decode_block_file, decrypt_block, BlockPlaintext, VectorClockEntry};
use crate::vault::orchestrators::read_vault_manifest_full;

/// Per-block decryption material derived once per `prepare_merge`
/// call. Holds the owner card's public-key bytes / fingerprints plus
/// the reader's secret keys parsed into their typed wrappers. The
/// `Sensitive` / `MlKem768Secret` fields are zeroized when this struct
/// drops, so callers shouldn't stash it past the function scope.
///
/// All fields are owned (no borrows from `UnlockedIdentity`) so the
/// owner's `pk_bundle_bytes` survives across the per-block loop without
/// re-encoding the card each iteration.
pub(super) struct BlockReaderKeys {
    owner_fp: [u8; 16],
    owner_ed_pk: crate::crypto::sig::Ed25519Public,
    owner_pq_pk: MlDsa65Public,
    owner_pk_bundle: Vec<u8>,
    reader_x_sk: X25519Secret,
    reader_pq_sk: MlKem768Secret,
}

/// Derive the owner public-key material + reader secret keys once for
/// the lifetime of a `prepare_merge` call. The owner card is re-read
/// from disk (Path B in the C.1.1b plan — VaultBundle does not cache
/// the owner card today; adding a cache touches the 1a ingest layer,
/// which is out of scope for Task 8). Returns a [`BlockReaderKeys`]
/// that holds every input the per-block `decrypt_block` call needs.
///
/// Stack-residue discipline: the X25519 secret is copied into a local
/// `[u8; 32]` so it can be wrapped in [`X25519Secret`] (== `Sensitive<
/// [u8; 32]>`), then the local stack copy is zeroized before the
/// function returns — matching the documented `Sensitive::new`
/// pattern from `crypto::kem::derive_wrap_key`. The ML-KEM-768 secret
/// is parsed directly from the `Sensitive<Vec<u8>>` exposed bytes; no
/// intermediate stack copy is made.
pub(super) fn derive_block_reader_keys(
    vault_folder: &Path,
    identity: &UnlockedIdentity,
) -> Result<BlockReaderKeys, SyncError> {
    // Re-load the owner card. Costs one manifest verify-and-decrypt
    // pass; the IBK is already cached on `identity`, so no Argon2id
    // re-derivation. The bundle could cache the owner card to skip
    // this read (plan Path A) — deferred per "out of scope for Task 8".
    let (owner_card, _manifest, _envelope_bytes) =
        read_vault_manifest_full(vault_folder, identity, None)?;

    let owner_card_bytes = owner_card
        .to_canonical_cbor()
        .map_err(crate::vault::VaultError::from)?;
    let owner_fp = fingerprint(&owner_card_bytes);
    let owner_ed_pk = owner_card.ed25519_pk;
    let owner_pq_pk = MlDsa65Public::from_bytes(&owner_card.ml_dsa_65_pk)
        .map_err(|e| SyncError::Vault(crate::vault::VaultError::from(e)))?;
    let owner_pk_bundle = owner_card
        .pk_bundle_bytes()
        .map_err(crate::vault::VaultError::from)?;

    let mut x_sk_bytes = *identity.identity.x25519_sk.expose();
    let reader_x_sk: X25519Secret = Sensitive::new(x_sk_bytes);
    x_sk_bytes.zeroize();
    let reader_pq_sk = MlKem768Secret::from_bytes(identity.identity.ml_kem_768_sk.expose())
        .map_err(|e| {
            SyncError::Vault(crate::vault::VaultError::from(
                crate::vault::block::BlockError::from(e),
            ))
        })?;

    Ok(BlockReaderKeys {
        owner_fp,
        owner_ed_pk,
        owner_pq_pk,
        owner_pk_bundle,
        reader_x_sk,
        reader_pq_sk,
    })
}

/// Decode and AEAD-decrypt one block envelope using the owner's keys
/// (single-owner v1: author == reader). Pure function over the
/// pre-derived [`BlockReaderKeys`]; errors are surfaced as
/// `SyncError::Vault`.
pub(super) fn decrypt_block_envelope(
    envelope_bytes: &[u8],
    keys: &BlockReaderKeys,
) -> Result<BlockPlaintext, SyncError> {
    let block_file = decode_block_file(envelope_bytes)
        .map_err(|e| SyncError::Vault(crate::vault::VaultError::from(e)))?;
    let plaintext = decrypt_block(
        &block_file,
        &keys.owner_fp,
        &keys.owner_pk_bundle,
        &keys.owner_ed_pk,
        &keys.owner_pq_pk,
        &keys.owner_fp,
        &keys.owner_pk_bundle,
        &keys.reader_x_sk,
        &keys.reader_pq_sk,
    )
    .map_err(|e| SyncError::Vault(crate::vault::VaultError::from(e)))?;
    Ok(plaintext)
}

/// Pair a copy block envelope with its parent manifest's
/// `vector_clock_summary` by matching the envelope's BLAKE3-256
/// fingerprint against `BlockEntry::fingerprint` on each copy manifest.
///
/// **Why fingerprint matching rather than positional index:** the 1a
/// ingestion layer populates `bundle.copies` (via
/// [`crate::sync::ingest::ingest_manifest_copies`]) and
/// `divergence.copy_envelopes` (via
/// [`crate::sync::ingest::ingest_block_divergence`]) from two
/// independent filesystem scans — sibling manifest files in the vault
/// root vs. sibling block files in `blocks/`. The two slices have no
/// enforced 1:1 positional alignment: a manifest sibling may not have
/// rewritten this particular block; a block sibling may be an orphan
/// left by a sync tool whose matching manifest sibling was cleaned up.
/// Pairing by positional index would silently fold the wrong vector
/// clock into `merge_block`, producing a structurally wrong merge
/// without any signal.
///
/// `BlockEntry::fingerprint` is the BLAKE3-256 of the complete block
/// file bytes (the same value `verify_block_fingerprints` checks at
/// `open_vault` time), so a fingerprint match uniquely identifies the
/// manifest that authored this envelope.
///
/// # Errors
///
/// - [`SyncError::InvalidArgument`] if no manifest in `copies` has a
///   `BlockEntry` for `block_uuid` whose `fingerprint` equals the
///   envelope's. This is an "orphan block sibling" condition:
///   structurally, the envelope authenticated through 1a (signed by the
///   canonical owner) but no authenticated copy manifest references it.
///   Surfacing the error rather than silently skipping or guessing a
///   clock keeps the merge result trustworthy — the user can clean
///   stale block siblings or report a 1a-ingest bug.
///
/// # Cost
///
/// One BLAKE3-256 of `envelope_bytes` (already verified by 1a on
/// ingest; redoing it here costs O(envelope size)) plus a linear scan
/// over `copies × blocks_per_manifest`. Acceptable at v1 scale.
pub(super) fn parent_block_clock(
    envelope_bytes: &[u8],
    block_uuid: &[u8; 16],
    copies: &[ManifestSnapshot],
) -> Result<Vec<VectorClockEntry>, SyncError> {
    let envelope_fp = *blake3_hash(envelope_bytes).as_bytes();
    for copy in copies {
        for entry in &copy.manifest.blocks {
            if entry.block_uuid == *block_uuid && entry.fingerprint == envelope_fp {
                return Ok(entry.vector_clock_summary.clone());
            }
        }
    }
    Err(SyncError::InvalidArgument {
        detail: format!(
            "orphan block sibling for block_uuid {block_uuid:02x?}: no copy manifest \
             in bundle.copies has a BlockEntry whose fingerprint matches the supplied \
             envelope; either a stale block file on disk or a 1a-ingest data shape bug",
        ),
    })
}
