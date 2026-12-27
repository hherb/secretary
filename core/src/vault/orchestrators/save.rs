//! [`save_block`]: encrypt and persist a new or updated block.

use std::path::Path;

use rand_core::{CryptoRng, RngCore};

use zeroize::Zeroize as _;

use crate::crypto::hash::hash as blake3_hash;
use crate::crypto::kem::MlKem768Public;
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{Ed25519Secret, MlDsa65Secret};
use crate::identity::card::ContactCard;
use crate::identity::fingerprint::fingerprint;

use super::*;
use crate::vault::session_state::ensure_manifest_unchanged_on_disk;
use crate::vault::{block, io};
use crate::vault::{BlockEntry, BlockHeader, BlockPlaintext, RecipientPublicKeys, VaultError};

/// Encrypt and persist a new (or updated) block in the vault.
///
/// Updates the in-memory `OpenVault.manifest` and `OpenVault.manifest_file`,
/// then re-writes both `blocks/<uuid>.cbor.enc` and `manifest.cbor.enc`
/// atomically. The block file is written FIRST and the manifest SECOND
/// (`docs/vault-format.md` §9): a crash between leaves a fresh orphan
/// block plus a stale manifest — recoverable on next open by either
/// retrying the save or trimming the orphan.
///
/// Recipients are public-key holders who can decrypt the block. The
/// caller's own owner card is NOT automatically included — pass it
/// explicitly if the caller should be a recipient (this matches the
/// "send-only mode" semantics where the owner can encrypt for others
/// without keeping a copy themselves). [`encrypt_block`](crate::vault::block::encrypt_block)
/// rejects an empty recipient list with
/// [`BlockError::EmptyRecipientList`](crate::vault::block::BlockError::EmptyRecipientList).
///
/// `device_uuid` identifies the writing device. This device's counter in
/// both the block's vector clock AND the manifest's vault-level vector
/// clock is incremented by 1 (or inserted at 1 if previously absent).
///
/// The block's `block_uuid` is taken from `plaintext.block_uuid` — the
/// caller is responsible for generating it. If a block with the same
/// `block_uuid` already exists in the manifest, this call replaces it
/// in-place (same UUID = update); otherwise a new entry is appended.
/// The block's `created_at_ms` is preserved across updates from the
/// existing manifest entry; for a brand-new block, `now_ms` is used.
///
/// A new block may not take a uuid that `manifest.trash` holds, purged or
/// not: that returns [`VaultError::BlockUuidInTrash`] before any write
/// (#771).
///
/// `now_ms` stamps:
/// - The new `BlockEntry.last_mod_ms`,
/// - The new `BlockEntry.created_at_ms` (only on first save),
/// - The manifest header's `last_mod_ms`,
/// - The block header's `last_mod_ms` (the block-level header is rebuilt
///   in full from `plaintext`'s metadata; `created_at_ms` carries the
///   block-entry value).
///
/// `rng` is consumed for: the block's BCK, every per-recipient KEM encap,
/// the block's body AEAD nonce, and the manifest's body AEAD nonce. Pass
/// `rand_core::OsRng` in production.
pub fn save_block(
    folder: &Path,
    open: &mut OpenVault,
    plaintext: BlockPlaintext,
    recipients: &[ContactCard],
    device_uuid: [u8; 16],
    now_ms: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), VaultError> {
    ensure_manifest_unchanged_on_disk(folder, &open.manifest_file)?; // #101

    // Determine whether this is an update (preserve created_at_ms and
    // continue the per-block clock from the existing manifest entry) or
    // a fresh insert (created_at_ms = now_ms, empty starting clock).
    let existing_idx = open
        .manifest
        .blocks
        .iter()
        .position(|b| b.block_uuid == plaintext.block_uuid);
    let (block_created_at_ms, mut block_clock) = match existing_idx {
        Some(i) => (
            open.manifest.blocks[i].created_at_ms,
            open.manifest.blocks[i].vector_clock_summary.clone(),
        ),
        None => {
            // #771: `blocks` and `trash` must stay disjoint (crypto-design §11.6).
            let trash = &open.manifest.trash;
            if trash.iter().any(|t| t.block_uuid == plaintext.block_uuid) {
                return Err(VaultError::BlockUuidInTrash {
                    block_uuid: plaintext.block_uuid,
                });
            }
            (now_ms, Vec::new())
        }
    };

    // Step 1: tick the block-level vector clock for this device.
    tick_clock(&mut block_clock, &device_uuid)?;

    // Step 2: build the §6.1 block header. The header's vector_clock
    // mirrors the block-entry summary so a single-author write produces
    // identical clocks at both layers.
    let header = BlockHeader {
        magic: crate::version::MAGIC,
        format_version: crate::version::FORMAT_VERSION,
        suite_id: crate::version::SUITE_ID,
        file_kind: block::FILE_KIND_BLOCK,
        vault_uuid: open.manifest.vault_uuid,
        block_uuid: plaintext.block_uuid,
        created_at_ms: block_created_at_ms,
        last_mod_ms: now_ms,
        vector_clock: block_clock.clone(),
    };

    // Step 3: translate &[ContactCard] → Vec<RecipientPublicKeys>.
    // We materialise the pk_bundle bytes and the typed ML-KEM-768 public
    // key once per recipient, then borrow into RecipientPublicKeys for
    // encrypt_block. Owned buffers live in `bundles` / `pq_pks`; the
    // borrowed `RecipientPublicKeys` references them.
    let mut bundles: Vec<Vec<u8>> = Vec::with_capacity(recipients.len());
    let mut pq_pks: Vec<MlKem768Public> = Vec::with_capacity(recipients.len());
    for r in recipients {
        bundles.push(r.pk_bundle_bytes()?);
        pq_pks.push(MlKem768Public::from_bytes(&r.ml_kem_768_pk).map_err(block::BlockError::from)?);
    }
    // Each recipient's fingerprint is the 16-byte identity fingerprint
    // over the canonical-CBOR signed contact card bytes (§6.1). This is
    // what lands in the §6.2 recipient table on the wire.
    let mut recipient_fps: Vec<[u8; 16]> = Vec::with_capacity(recipients.len());
    for r in recipients {
        recipient_fps.push(fingerprint(&r.to_canonical_cbor()?));
    }
    let recipient_keys: Vec<RecipientPublicKeys<'_>> = recipients
        .iter()
        .enumerate()
        .map(|(i, r)| RecipientPublicKeys {
            fingerprint: recipient_fps[i],
            pk_bundle: &bundles[i],
            x25519_pk: &r.x25519_pk,
            ml_kem_768_pk: &pq_pks[i],
        })
        .collect();

    // Owner-side sender keys. Re-wrap the bundle's raw seed bytes into the
    // typed ML-DSA-65 / Ed25519 secret-key holders that encrypt_block
    // expects. Ed25519Secret is a Sensitive<[u8; 32]> alias — we allocate a
    // fresh Sensitive to keep the bundle's owner copy intact. The
    // intermediate `ed_sk_bytes` is a stack copy of the owner's Ed25519 SK;
    // bind it explicitly so we can zeroize it after the move.
    let owner_pk_bundle = open.owner_card.pk_bundle_bytes()?;
    let owner_fp = fingerprint(&open.owner_card.to_canonical_cbor()?);
    let mut ed_sk_bytes = *open.identity.ed25519_sk.expose();
    let owner_ed_sk: Ed25519Secret = Sensitive::new(ed_sk_bytes);
    ed_sk_bytes.zeroize();
    let owner_pq_sk = MlDsa65Secret::from_bytes(open.identity.ml_dsa_65_sk.expose())?;

    // Step 4: encrypt_block (signs internally, §6.5 step 7).
    let block_file = block::encrypt_block(
        rng,
        &header,
        &plaintext,
        &owner_fp,
        &owner_pk_bundle,
        &owner_ed_sk,
        &owner_pq_sk,
        &recipient_keys,
    )?;

    // Step 5: encode the block file to its on-disk byte form.
    let block_file_bytes = block::encode_block_file(&block_file)?;

    // Step 6: BLAKE3-256 fingerprint of the on-disk bytes — this is the
    // value the manifest's BlockEntry.fingerprint commits to.
    let block_fp: [u8; 32] = *blake3_hash(&block_file_bytes).as_bytes();

    // Step 7: atomic-write the block file. blocks/ subdirectory is created
    // if missing; filename is the lowercase hyphenated UUID + ".cbor.enc"
    // (mirrors the contacts/<uuid>.card naming pattern).
    let blocks_dir = folder.join(BLOCKS_SUBDIR);
    std::fs::create_dir_all(&blocks_dir).map_err(|e| VaultError::Io {
        context: "failed to create blocks/ subdirectory",
        source: e,
    })?;
    let block_uuid_hex = format_uuid_hyphenated(&plaintext.block_uuid);
    let block_path = blocks_dir.join(format!("{block_uuid_hex}.cbor.enc"));
    io::write_atomic(&block_path, &block_file_bytes).map_err(|e| VaultError::Io {
        context: "failed to write block file",
        source: e,
    })?;

    // Step 8: build the new BlockEntry. recipients[i].contact_uuid drives
    // the §4.2 BlockEntry.recipients list. The encoder sorts on emit so
    // in-memory order is irrelevant; we keep insertion order for clarity.
    let new_entry = BlockEntry {
        block_uuid: plaintext.block_uuid,
        block_name: plaintext.block_name.clone(),
        fingerprint: block_fp,
        recipients: recipients.iter().map(|r| r.contact_uuid).collect(),
        vector_clock_summary: block_clock,
        suite_id: crate::version::SUITE_ID,
        created_at_ms: block_created_at_ms,
        last_mod_ms: now_ms,
        unknown: std::collections::BTreeMap::new(),
    };

    // Step 9: replace existing entry or append. Same-UUID = update.
    match existing_idx {
        Some(i) => open.manifest.blocks[i] = new_entry,
        None => open.manifest.blocks.push(new_entry),
    }

    // Step 10: tick the manifest-level (vault-level) vector clock.
    tick_clock(&mut open.manifest.vector_clock, &device_uuid)?;

    // Steps 11-13: refresh the manifest header (vault_uuid + created_at_ms
    // preserved; last_mod_ms advances), draw a fresh AEAD nonce, hybrid-sign
    // over the updated body, and atomic-write — the shared re-sign tail
    // (#377). Block-first-then-manifest ordering is preserved by step 7 →
    // this write. The owner keys are re-wrapped from `open.identity` inside
    // the helper; the `owner_ed_sk` bound above for `encrypt_block` is not
    // reused here.
    let new_manifest_file = resign_and_write_manifest(
        folder,
        &open.manifest,
        &open.identity,
        &open.identity_block_key,
        &open.manifest_file.header,
        now_ms,
        owner_fp,
        rng,
        "failed to write manifest.cbor.enc",
    )?;

    // Step 14: refresh the in-memory manifest envelope so subsequent
    // saves chain off the new clock and the new author signature.
    open.manifest_file = new_manifest_file;

    Ok(())
}
