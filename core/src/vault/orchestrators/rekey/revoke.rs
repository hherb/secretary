//! [`revoke_block_recipient`]: remove a recipient from a shared block.

use std::path::Path;

use rand_core::{CryptoRng, RngCore};

use crate::crypto::sig::{Ed25519Secret, MlDsa65Secret};
use crate::identity::card::ContactCard;
use crate::identity::fingerprint::fingerprint;

use super::*;
use crate::vault::ids::{BlockUuid, DeviceUuid, RecipientUuid};
use crate::vault::orchestrators::verify::read_verified_block_file;
use crate::vault::session_state::ensure_manifest_unchanged_on_disk;
use crate::vault::VaultError;

/// Revoke a recipient from a shared block (§6 revoke / unshare primitive).
///
/// The inverse of [`share_block`]: rotates the block content key, re-wraps for
/// the remaining recipients only, drops `revoked_recipient_uuid` from the
/// manifest `BlockEntry.recipients`, ticks the manifest clock, re-signs
/// (Ed25519 ∧ ML-DSA-65) and writes atomically (block then manifest).
///
/// Author-only (single-owner, like `share_block`). `existing_recipient_cards`
/// must cover every recipient currently in the §6.2 wire table, INCLUDING the
/// revoke target (needed to resolve the table). The revoked contact's card is
/// left in `contacts/` untouched — card deletion is a separate concern.
///
/// Mirrors `share_block`'s validation (locate → read+decode → author check)
/// but adds a fail-fast owner-revoke guard and inverts share's duplicate-
/// recipient check into a require-present + split. Where `share_block` rejects
/// an *already-present* recipient ([`VaultError::RecipientAlreadyPresent`]),
/// revoke instead requires the target *be* present
/// ([`VaultError::RecipientNotPresent`] otherwise) and splits the resolved
/// cards into the "keep" set vs the revoked one. The shared re-key engine
/// (`rewrite_block_with_recipients`) is then invoked with
/// `card_to_persist = None` — revoke grants no new access, so no contact card
/// is written.
///
/// Body step numbering follows the design spec
/// (`docs/superpowers/specs/2026-06-04-d110-revoke-block-recipient-design.md`
/// §4.2): (1) locate entry, (2) read + decode, (3) author check, (4) owner-
/// revoke guard, (5) resolve wraps → cards, (6) target-present check, (7) build
/// the final recipient set, (8) delegate to the re-key engine.
///
/// # Errors
/// - [`VaultError::BlockNotFound`] — `block_uuid` absent from the manifest.
/// - [`VaultError::NotAuthor`] — caller is not the block's single-owner author.
/// - [`VaultError::CannotRevokeOwner`] — `revoked_recipient_uuid` is the owner;
///   the owner is always a recipient and must remain one (rejected up-front,
///   before any re-key).
/// - [`VaultError::MissingRecipientCard`] — a current wrap has no supplying card.
/// - [`VaultError::RecipientNotPresent`] — `revoked_recipient_uuid` is not a
///   current recipient.
///
/// # Forward secrecy
/// Revocation protects FUTURE block-versions only. The revoked party may retain
/// plaintext/keys already seen; `core` cannot un-see them. See `docs/`.
#[allow(clippy::too_many_arguments)]
pub fn revoke_block_recipient(
    folder: &Path,
    open: &mut OpenVault,
    block_uuid: BlockUuid,
    author_card: &ContactCard,
    author_sk_ed: &Ed25519Secret,
    author_sk_pq: &MlDsa65Secret,
    existing_recipient_cards: &[ContactCard],
    revoked_recipient_uuid: RecipientUuid,
    device_uuid: DeviceUuid,
    now_ms: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), VaultError> {
    ensure_manifest_unchanged_on_disk(folder, &open.manifest_file)?; // #101

    // Unwrap the id newtypes once; the body addresses the block / revoke target
    // by raw bytes (manifest scan, set filter, owner check). The three roles
    // (`block_uuid`, `revoked_recipient_uuid`, `device_uuid`) are distinct types
    // at the call boundary, so a transposition is a compile error (#183);
    // `device_uuid` stays a `DeviceUuid` and flows typed into the re-key engine.
    let block_uuid = block_uuid.into_inner();
    let revoked_recipient_uuid = revoked_recipient_uuid.into_inner();

    // Step 1: locate the manifest BlockEntry (mirror share_block step 1).
    let entry_idx = open
        .manifest
        .blocks
        .iter()
        .position(|b| b.block_uuid == block_uuid)
        .ok_or(VaultError::BlockNotFound { block_uuid })?;

    // Step 2: read the on-disk block file and decode the §6.1 envelope
    // (mirror share_block step 2). VL-2: same manifest-fingerprint binding
    // so a rolled-back block cannot be laundered through a revoke re-key.
    let block_file = read_verified_block_file(
        folder,
        &open.manifest.blocks[entry_idx],
        "revoke_block_recipient",
    )?;

    // Step 3 (author check, part 1 of 2): re-derive author fingerprint,
    // compare to the on-disk `author_fingerprint` (mirror share_block's
    // fingerprint check).
    let author_card_bytes = author_card.to_canonical_cbor()?;
    let author_fp = fingerprint(&author_card_bytes);
    if author_fp != block_file.author_fingerprint {
        return Err(VaultError::NotAuthor {
            expected: block_file.author_fingerprint,
            got: author_fp,
        });
    }

    // Step 3 (author check, part 2 of 2): PR-B single-owner restriction
    // (mirror share_block's single-owner check). The §6.4 decrypt inside
    // the helper pairs `open.identity` reader secret-keys with
    // `author_fp`; that pairing is sound only when caller == author. See
    // the matching `share-as-fork` TODO at the `share_block` call site.
    if author_card.contact_uuid != open.identity.user_uuid {
        return Err(VaultError::NotAuthor {
            expected: block_file.author_fingerprint,
            got: author_fp,
        });
    }

    // Step 4 (owner-revoke guard): the owner/author is ALWAYS a recipient
    // and must remain one — re-keying without them would brick the block
    // (no future decrypt-as-author for re-key/re-share). Reject up-front,
    // before any re-key. This is the guard that has no `share_block`
    // analogue, hence the spec numbering diverges from share here.
    if revoked_recipient_uuid == open.identity.user_uuid {
        return Err(VaultError::CannotRevokeOwner);
    }

    // Steps 5 + 6: resolve every wrap to a supplying card (step 5, the
    // same resolve as share's wrap-resolution) AND locate the revoke
    // target (step 6). Build the (fingerprint → card) lookup, walk the
    // wire table, and split resolved cards into the final "keep" set vs
    // the single revoked card. The split is the INVERSION of share's
    // duplicate-recipient check: share rejects a present recipient, revoke
    // requires one. The target MUST be present, else `RecipientNotPresent`.
    let mut card_lookup: Vec<(crate::identity::fingerprint::Fingerprint, &ContactCard)> =
        Vec::with_capacity(existing_recipient_cards.len());
    for c in existing_recipient_cards {
        let fp = fingerprint(&c.to_canonical_cbor()?);
        card_lookup.push((fp, c));
    }
    let mut final_cards: Vec<&ContactCard> = Vec::with_capacity(block_file.recipients.len());
    let mut found_target = false;
    for wrap in &block_file.recipients {
        let card = card_lookup
            .iter()
            .find(|(fp, _)| *fp == wrap.recipient_fingerprint)
            .map(|(_, c)| *c)
            .ok_or(VaultError::MissingRecipientCard {
                fingerprint: wrap.recipient_fingerprint,
            })?;
        if card.contact_uuid == revoked_recipient_uuid {
            found_target = true; // drop from the final set
        } else {
            final_cards.push(card);
        }
    }
    if !found_target {
        return Err(VaultError::RecipientNotPresent);
    }

    // Step 7: final manifest recipient uuids = current minus the target.
    // This list is built from `manifest.recipients` (manifest order),
    // whereas `final_cards` above is built from `block_file.recipients`
    // (wire-table order). The two orderings need not match — the manifest
    // `recipients` list is SET-semantics (a UUID set for enumeration), not
    // positionally aligned with the §6.2 wire table. Correctness depends
    // only on both describing the same recipient *set*; the re-key uses
    // `final_cards` (wire order) and the manifest stores `final_uuids`.
    let final_uuids: Vec<[u8; 16]> = open.manifest.blocks[entry_idx]
        .recipients
        .iter()
        .copied()
        .filter(|u| *u != revoked_recipient_uuid)
        .collect();

    // Steps 8–18: delegate to the shared re-key engine. `card_to_persist`
    // is `None` — revoke grants no new access, so no contact card is
    // written or deleted.
    rewrite_block_with_recipients(
        folder,
        open,
        BlockRekey {
            block_file: &block_file,
            entry_idx,
            signer: AuthorSigner {
                card: author_card,
                fingerprint: author_fp,
                sk_ed: author_sk_ed,
                sk_pq: author_sk_pq,
            },
            final_recipient_cards: &final_cards,
            final_recipient_uuids: final_uuids,
            card_to_persist: None,
            device_uuid,
            now_ms,
        },
        rng,
    )
}
