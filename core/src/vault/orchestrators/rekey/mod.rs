//! The shared re-key engine behind [`share_block`] and
//! [`revoke_block_recipient`]. Both callers are child modules, so the engine
//! and its parameter objects stay private to this subtree.

use std::path::Path;

use rand_core::{CryptoRng, RngCore};

use zeroize::Zeroize as _;

use crate::crypto::aead;
use crate::crypto::hash::hash as blake3_hash;
use crate::crypto::kem::MlKem768Public;
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{Ed25519Secret, MlDsa65Public, MlDsa65Secret};
use crate::identity::card::ContactCard;
use crate::identity::fingerprint::{fingerprint, Fingerprint};

use super::*;
use crate::vault::ids::{DeviceUuid, RecipientUuid};
use crate::vault::{block, io, manifest};
use crate::vault::{BlockEntry, BlockHeader, ManifestHeader, RecipientPublicKeys, VaultError};

mod revoke;
mod share;

pub use revoke::revoke_block_recipient;
pub use share::share_block;

/// The author's signing identity, threaded into the re-key engine as a cohesive
/// unit (was four adjacent positional args). For v1 single-owner vaults the
/// author is the calling owner; `fingerprint` is the BLAKE3 fingerprint of
/// `card`'s canonical bytes, supplied by the caller (which already derived it for
/// its own author check) to avoid recomputation.
struct AuthorSigner<'a> {
    card: &'a ContactCard,
    fingerprint: Fingerprint,
    sk_ed: &'a Ed25519Secret,
    sk_pq: &'a MlDsa65Secret,
}

/// Parameter object for [`rewrite_block_with_recipients`]: every per-call input
/// other than the ambient vault context (`folder`, `open`) and the `rng`.
///
/// Constructed by field name at each call site, so a positional transposition of
/// same-typed values (the original `#[allow(clippy::too_many_arguments)]`
/// hazard) is no longer expressible. `device_uuid` is a [`DeviceUuid`] newtype
/// and `card_to_persist`'s owner is a [`RecipientUuid`], so even those scalar
/// roles are type-distinct.
struct BlockRekey<'a> {
    /// The decoded §6.1 envelope of the block being re-keyed (read by the caller).
    block_file: &'a block::BlockFile,
    /// Index of this block's `BlockEntry` in `open.manifest.blocks` (located by
    /// the caller for its own steps; reused here to avoid a second scan).
    entry_idx: usize,
    /// The author's signing identity (card + fingerprint + hybrid secret keys).
    signer: AuthorSigner<'a>,
    /// The final recipient set in wire order (cards), as resolved by the caller.
    final_recipient_cards: &'a [&'a ContactCard],
    /// The final recipient set as manifest UUIDs. Kept as raw `[u8; 16]` (the
    /// on-disk `BlockEntry.recipients` type); set-semantics, not positional.
    final_recipient_uuids: Vec<[u8; 16]>,
    /// Optional contact card to persist to `contacts/<uuid>.card` (share grants a
    /// new recipient access; revoke passes `None`).
    card_to_persist: Option<(&'a [u8], RecipientUuid)>,
    /// The device performing the write; ticks the manifest-level vector clock.
    device_uuid: DeviceUuid,
    /// Wall-clock millis stamped onto the block + manifest `last_mod_ms`.
    now_ms: u64,
}

/// Re-key a block for a given final recipient set and re-sign the manifest.
///
/// Shared crypto engine behind both `share_block` (final set = existing ++ new)
/// and `revoke_block_recipient` (final set = existing \ target). Performs §6.4
/// decrypt-as-author → fresh-BCK §6.5 re-encrypt → atomic block write → optional
/// recipient-card persist → manifest BlockEntry update → vault clock tick →
/// manifest re-sign (Ed25519 ∧ ML-DSA-65) → atomic manifest write, preserving the
/// block-first → manifest-second ordering of §9.
///
/// Callers perform steps 1–6 (locate entry, read+decode block, author check,
/// single-owner check, wire-table resolution) and pass the results in via
/// [`BlockRekey`].
///
/// INVARIANT (#350, load-bearing for [`crate::vault::repair_vault`]):
/// this function re-encrypts the decrypted plaintext **unchanged** and
/// preserves the block-level vector clock — so within an equal-clock
/// class, only the recipient set can differ between generations. The
/// repair orchestrator's Equal-clock adoption gate (subset-only) depends
/// on exactly that "equal clock ⇒ identical plaintext" property. If a
/// future change mutates the plaintext here, it MUST tick the block
/// clock (see the guard comment at step 9/10).
fn rewrite_block_with_recipients(
    folder: &Path,
    open: &mut OpenVault,
    req: BlockRekey<'_>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), VaultError> {
    let BlockRekey {
        block_file,
        entry_idx,
        signer,
        final_recipient_cards,
        final_recipient_uuids,
        card_to_persist,
        device_uuid,
        now_ms,
    } = req;
    let AuthorSigner {
        card: author_card,
        fingerprint: author_fp,
        sk_ed: author_sk_ed,
        sk_pq: author_sk_pq,
    } = signer;

    // Core-level defense-in-depth (#359): if a contact card will be persisted,
    // validate it BEFORE any destructive re-write — it must parse, its hybrid
    // self-signature (Ed25519 ∧ ML-DSA-65) must verify, and its self-verified
    // `contact_uuid` must equal the path key. A substituted card that slipped
    // past a buggy in-repo caller (the FFI bridge's `share::share_block`
    // enforces the same verify + TOFU non-overwrite for all production callers)
    // would otherwise let a later re-key wrap the block content key to the
    // attacker's keys. Checked up-front so a bad card cannot leave a
    // half-rotated block on disk.
    if let Some((card_bytes, card_uuid)) = card_to_persist {
        let parsed = ContactCard::from_canonical_cbor(card_bytes)?;
        parsed.verify_self()?;
        if &parsed.contact_uuid != card_uuid.as_bytes() {
            return Err(VaultError::ContactCardUuidMismatch {
                path_uuid: *card_uuid.as_bytes(),
                card_uuid: parsed.contact_uuid,
            });
        }
    }

    // Recompute the block path from the block UUID (callers read the block
    // from this same location in step 2).
    let blocks_dir = folder.join(BLOCKS_SUBDIR);
    let block_uuid_hex = format_uuid_hyphenated(&block_file.header.block_uuid);
    let block_path = blocks_dir.join(format!("{block_uuid_hex}.cbor.enc"));

    // Step 7: decrypt the existing block under the author's reader
    // identity. The author MUST be a current recipient (operational
    // restriction documented at the `share_block` /
    // `revoke_block_recipient` call sites) — `decrypt_block` returns
    // `NotARecipient` otherwise, which propagates as
    // `VaultError::Block`.
    //
    // We pass author = sender = reader: the §6.4 author cross-check
    // (sender_card_fingerprint vs block.author_fingerprint) was
    // already validated by step 3, so this re-check is a tautology
    // here, but the API forces us to thread it.
    //
    // TODO(share-as-fork): the reader-side arguments below
    // (`&author_fp`, `&author_pk_bundle`, `&reader_x_sk`,
    // `&reader_pq_sk`) are the second touchpoint of the single-owner
    // restriction pinned at the `contact_uuid == user_uuid` guard at
    // the `share_block` / `revoke_block_recipient` call sites. When
    // share-as-fork lands, the reader fingerprint /
    // pk-bundle pair must come from `open.owner_card` (the calling
    // owner) rather than from the original author, and the reader
    // secret-keys already do come from `open.identity` — the pairing
    // (author-fp, owner-secret-keys) is what makes the current
    // arrangement only valid when caller == author. Grep for
    // `share-as-fork` to find the matching guard.
    let author_pk_bundle = author_card.pk_bundle_bytes()?;
    let mut x_sk_bytes = *open.identity.x25519_sk.expose();
    let reader_x_sk: crate::crypto::kem::X25519Secret = Sensitive::new(x_sk_bytes);
    x_sk_bytes.zeroize();
    let reader_pq_sk =
        crate::crypto::kem::MlKem768Secret::from_bytes(open.identity.ml_kem_768_sk.expose())
            .map_err(block::BlockError::from)?;
    let author_pq_pk = MlDsa65Public::from_bytes(&author_card.ml_dsa_65_pk)?;
    let plaintext = block::decrypt_block(
        block_file,
        &author_fp,
        &author_pk_bundle,
        &author_card.ed25519_pk,
        &author_pq_pk,
        &author_fp,
        &author_pk_bundle,
        &reader_x_sk,
        &reader_pq_sk,
    )?;

    // Step 8: build the final recipient set (supplied by the caller in
    // wire order). Materialise owned buffers (pk-bundles, parsed
    // ML-KEM-768 PKs, fingerprints) before building the borrow-laden
    // `RecipientPublicKeys` view, mirroring `save_block`'s shape.
    let mut bundles: Vec<Vec<u8>> = Vec::with_capacity(final_recipient_cards.len());
    let mut pq_pks: Vec<MlKem768Public> = Vec::with_capacity(final_recipient_cards.len());
    let mut recipient_fps: Vec<crate::identity::fingerprint::Fingerprint> =
        Vec::with_capacity(final_recipient_cards.len());
    for r in final_recipient_cards {
        bundles.push(r.pk_bundle_bytes()?);
        pq_pks.push(MlKem768Public::from_bytes(&r.ml_kem_768_pk).map_err(block::BlockError::from)?);
        recipient_fps.push(fingerprint(&r.to_canonical_cbor()?));
    }
    let recipient_keys: Vec<RecipientPublicKeys<'_>> = final_recipient_cards
        .iter()
        .enumerate()
        .map(|(i, r)| RecipientPublicKeys {
            fingerprint: recipient_fps[i],
            pk_bundle: &bundles[i],
            x25519_pk: &r.x25519_pk,
            ml_kem_768_pk: &pq_pks[i],
        })
        .collect();

    // Step 9: rebuild the §6.1 block header. Preserve `block_uuid`,
    // `created_at_ms`, and the existing per-block vector clock — the
    // *content* didn't change, so neither does its clock. `last_mod_ms`
    // advances to `now_ms` (the block's wire-level state moved even
    // if the plaintext didn't).
    //
    // GUARD (#350): if this function ever mutates the plaintext between
    // step 7's decrypt and step 10's re-encrypt, it MUST tick the block
    // clock here instead of preserving it. repair_vault's Equal-clock
    // adoption gate is sound only because equal-clock ⇒ identical
    // plaintext (adoption can then only narrow the recipient set) —
    // see repair.rs Gate 3b.
    let new_header = BlockHeader {
        magic: crate::version::MAGIC,
        format_version: crate::version::FORMAT_VERSION,
        suite_id: crate::version::SUITE_ID,
        file_kind: block::FILE_KIND_BLOCK,
        vault_uuid: block_file.header.vault_uuid,
        block_uuid: block_file.header.block_uuid,
        created_at_ms: block_file.header.created_at_ms,
        last_mod_ms: now_ms,
        vector_clock: block_file.header.vector_clock.clone(),
    };

    // Step 10: re-encrypt with the new recipient set. encrypt_block
    // rotates the BCK, draws a fresh AEAD nonce, and produces a fresh
    // §6.1 hybrid signature under the author's SKs.
    let new_block_file = block::encrypt_block(
        rng,
        &new_header,
        &plaintext,
        &author_fp,
        &author_pk_bundle,
        author_sk_ed,
        author_sk_pq,
        &recipient_keys,
    )?;
    let new_block_file_bytes = block::encode_block_file(&new_block_file)?;
    let new_block_fp: [u8; 32] = *blake3_hash(&new_block_file_bytes).as_bytes();

    // Step 11: atomic-write the rotated block file. blocks/ already
    // exists (the file we read from was inside it) but defensively
    // ensure it.
    std::fs::create_dir_all(&blocks_dir).map_err(|e| VaultError::Io {
        context: "failed to ensure blocks/ subdirectory",
        source: e,
    })?;
    io::write_atomic(&block_path, &new_block_file_bytes).map_err(|e| VaultError::Io {
        context: "failed to re-write block file",
        source: e,
    })?;

    // Step 12: optionally persist a recipient's contact card to
    // `contacts/<uuid>.card` so future readers can decrypt without
    // the caller threading the card. Idempotent: if the file already
    // exists (e.g. because the caller imported the card before
    // calling share_block), we overwrite with the same canonical
    // bytes — no semantic difference. `revoke_block_recipient` passes
    // `None` (no new card is granted access).
    //
    // Persist the (already verified up-front, #359) recipient card so future
    // readers can decrypt without the caller threading it. Idempotent: an
    // existing file is overwritten with the same canonical bytes. The byte-level
    // TOFU non-overwrite guard remains in the FFI bridge; all production callers
    // route through it. `revoke_block_recipient` passes `None`.
    if let Some((card_bytes, card_uuid)) = card_to_persist {
        let contacts_dir = folder.join(CONTACTS_SUBDIR);
        std::fs::create_dir_all(&contacts_dir).map_err(|e| VaultError::Io {
            context: "failed to ensure contacts/ subdirectory",
            source: e,
        })?;
        let recipient_uuid_hex = format_uuid_hyphenated(card_uuid.as_bytes());
        let recipient_card_path = contacts_dir.join(format!("{recipient_uuid_hex}.card"));
        io::write_atomic(&recipient_card_path, card_bytes).map_err(|e| VaultError::Io {
            context: "failed to write new recipient contact card",
            source: e,
        })?;
    }

    // Step 13: update the manifest's BlockEntry. `recipients` becomes
    // the caller-supplied final set; `fingerprint` reflects the new
    // on-disk BLAKE3; `last_mod_ms` advances. `vector_clock_summary`
    // is preserved (block clock did not tick). `block_name` and
    // `created_at_ms` are unchanged.
    let updated_entry = {
        let old = &open.manifest.blocks[entry_idx];
        BlockEntry {
            block_uuid: old.block_uuid,
            block_name: old.block_name.clone(),
            fingerprint: new_block_fp,
            recipients: final_recipient_uuids,
            vector_clock_summary: old.vector_clock_summary.clone(),
            suite_id: old.suite_id,
            created_at_ms: old.created_at_ms,
            last_mod_ms: now_ms,
            unknown: old.unknown.clone(),
        }
    };
    open.manifest.blocks[entry_idx] = updated_entry;

    // Step 14: tick the manifest-level vector clock for this device.
    // Sharing changes the manifest's content (recipient list +
    // block-fingerprint), so the vault-level clock advances.
    tick_clock(&mut open.manifest.vector_clock, device_uuid.as_bytes())?;

    // Step 15: refresh manifest header. vault_uuid + created_at_ms
    // are preserved; only last_mod_ms advances.
    let new_manifest_header = ManifestHeader {
        vault_uuid: open.manifest_file.header.vault_uuid,
        created_at_ms: open.manifest_file.header.created_at_ms,
        last_mod_ms: now_ms,
    };

    // Step 16: re-sign manifest with the author's SKs. The manifest's
    // `author_fingerprint` is unchanged (the manifest author is the
    // same identity that authored the block — for a single-owner
    // vault these are the same key pair). The manifest's IBK is
    // unchanged; we draw a fresh AEAD nonce.
    let manifest_aead_nonce = aead::random_nonce(rng);
    let new_manifest_file = manifest::sign_manifest(
        new_manifest_header,
        &open.manifest,
        &open.identity_block_key,
        &manifest_aead_nonce,
        open.manifest_file.author_fingerprint,
        author_sk_ed,
        author_sk_pq,
    )?;
    let manifest_bytes = manifest::encode_manifest_file(&new_manifest_file)?;

    // Step 17: atomic-write manifest (block-first → manifest-second
    // ordering matches save_block + §9 line 430).
    let manifest_path = folder.join(MANIFEST_FILENAME);
    io::write_atomic(&manifest_path, &manifest_bytes).map_err(|e| VaultError::Io {
        context: "failed to write manifest.cbor.enc after block re-key",
        source: e,
    })?;

    // Step 18: refresh the in-memory manifest envelope.
    open.manifest_file = new_manifest_file;

    Ok(())
}
