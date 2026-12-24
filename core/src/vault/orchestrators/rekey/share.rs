//! [`share_block`]: add a recipient to an existing block.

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

/// Add a new recipient to an existing block — author-only re-sign.
///
/// `share_block` is the mechanism for granting an additional party
/// access to an already-encrypted block. Conceptually:
///
/// 1. The §6.2 recipient table is part of the §6.1 *signed range*
///    (the §6.1 hybrid signature covers `magic..aead_tag`, which
///    contains `recipient_entries`). Adding an entry therefore
///    invalidates the existing signature and requires a fresh one.
/// 2. Producing a fresh signature requires the original author's
///    secret keys — anyone else's signature would silently change
///    `author_fingerprint` and break attribution. PR-B's `share_block`
///    is consequently **author-only**: the caller MUST hold the
///    matching `author_sk_ed` / `author_sk_pq`, and the function
///    cross-checks them against the block's `author_fingerprint`
///    before doing any work. Mismatch → [`VaultError::NotAuthor`].
///
/// The "share-as-fork" path (decrypt the block as a recipient, mint a
/// fresh authored block under the caller's own identity) is NOT
/// implemented in PR-B. That path produces a different
/// `author_fingerprint` and a different `block_uuid`, which is a
/// distinct user-visible operation; deferring it keeps `share_block`'s
/// surface focused on the "owner extends access" case.
///
/// **Operational restriction.** Because `share_block` rotates the
/// block content key (BCK) and re-encrypts the body, the author must
/// also be a *current recipient* of the block — the BCK lives
/// exclusively inside per-recipient wraps and is otherwise
/// unrecoverable. An author who deliberately omitted themselves at
/// `save_block` time (the "send-only" mode where the author encrypts
/// for others without keeping a copy) cannot later call `share_block`
/// on that same block; the decrypt step in §6.4 surfaces as
/// [`BlockError::NotARecipient`](crate::vault::block::BlockError::NotARecipient) propagated through
/// [`VaultError::Block`]. This restriction is intentional: the
/// alternative would mean retaining the BCK in some side channel,
/// which is exactly the property send-only mode opts out of.
///
/// Wire-level effect:
///
/// - The block file at `blocks/<block_uuid>.cbor.enc` is rewritten
///   atomically (§9). A fresh BCK, fresh AEAD nonce, fresh
///   per-recipient hybrid-KEM wraps for everyone (existing + new),
///   and a fresh §6.1 hybrid signature are produced. The
///   `block_uuid`, `created_at_ms`, and the block-level vector clock
///   are preserved verbatim — the block's *content* did not change,
///   so its per-block clock is not ticked.
/// - The manifest's `BlockEntry` for this block is updated:
///   `recipients` extends with the new contact UUID, `fingerprint`
///   reflects the new on-disk BLAKE3, and `last_mod_ms` advances to
///   `now_ms`.
/// - The manifest-level vector clock is ticked for `device_uuid`
///   (the manifest's *content* did change — its recipient list and
///   block fingerprint moved). The manifest header's `last_mod_ms`
///   advances to `now_ms`.
/// - `open.manifest` and `open.manifest_file` are refreshed in place
///   so subsequent calls chain off the new state.
///
/// Atomic-write ordering matches `save_block`: block first, manifest
/// second, mirroring `docs/vault-format.md` §9. A crash between leaves
/// a fresh block whose recipients exceed the manifest's view —
/// recoverable on next open by trimming the orphan or retrying the
/// share.
///
/// Parameter notes:
///
/// - `author_card`: the author's full [`ContactCard`]. Required so
///   the orchestrator can recompute the author's fingerprint from
///   canonical bytes (rather than from the public-key tuple — the
///   spec-aligned identity is "the fingerprint of the canonical
///   contact card", §6). PR-B's `share_block` is restricted to the
///   single-owner case: `author_card.contact_uuid` must equal
///   `open.identity.user_uuid`, else [`VaultError::NotAuthor`]. A
///   future "share-as-fork" PR lifts this restriction. There is no
///   SK↔PK pre-flight cross-check today (`crypto::sig` does not
///   expose "derive PK from SK" entry points); a mismatched
///   (author_card, author_sk_*) tuple surfaces on the next
///   `open_vault` as a hybrid-signature verification failure.
///
/// - `existing_recipient_cards`: the contact cards for every
///   recipient currently in the block's recipient table, **including
///   the author if the author is also a recipient**. The orchestrator
///   uses these cards to rebuild the per-recipient
///   [`RecipientPublicKeys`] inputs to `encrypt_block`. Today this
///   list is the caller's responsibility to assemble — the orchestrator
///   does not read `contacts/<uuid>.card` files automatically. (When a
///   future PR adds a generic "load contact card by UUID" path, this
///   parameter can be inferred from `BlockEntry.recipients` instead.)
///   Any wrap whose fingerprint cannot be matched against the supplied
///   list surfaces as [`VaultError::MissingRecipientCard`].
///
/// - `new_recipient`: the contact card to grant access. Its
///   fingerprint must NOT already appear in the block's recipient
///   table; duplicate sharing surfaces as
///   [`VaultError::RecipientAlreadyPresent`]. The card is also written
///   to `contacts/<uuid>.card` so future reads (`open_vault`,
///   `decrypt_block` callers) can locate the public keys without the
///   share path's caller-supplied list.
///
/// - `device_uuid`: the writing device. Ticks the manifest-level
///   vector clock; the *block's* per-block clock is NOT ticked
///   (sharing didn't change content).
///
/// - `now_ms`: stamps `BlockEntry.last_mod_ms` and the manifest
///   header's `last_mod_ms`.
///
/// - `rng`: consumed for the new BCK, every per-recipient encap, the
///   new block AEAD nonce, and the manifest's body AEAD nonce.
#[allow(clippy::too_many_arguments)]
pub fn share_block(
    folder: &Path,
    open: &mut OpenVault,
    block_uuid: BlockUuid,
    author_card: &ContactCard,
    author_sk_ed: &Ed25519Secret,
    author_sk_pq: &MlDsa65Secret,
    existing_recipient_cards: &[ContactCard],
    new_recipient: &ContactCard,
    device_uuid: DeviceUuid,
    now_ms: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), VaultError> {
    ensure_manifest_unchanged_on_disk(folder, &open.manifest_file)?; // #101

    // Unwrap the block-id newtype once; the body addresses the block by raw
    // bytes (manifest scan, on-disk path). `device_uuid` stays a `DeviceUuid`
    // and flows typed into the re-key engine.
    let block_uuid = block_uuid.into_inner();

    // Step 1: locate the manifest BlockEntry. Bail before any I/O if
    // the caller is asking about an unknown block.
    let entry_idx = open
        .manifest
        .blocks
        .iter()
        .position(|b| b.block_uuid == block_uuid)
        .ok_or(VaultError::BlockNotFound { block_uuid })?;

    // Step 2: read the on-disk block file and decode the §6.1 envelope.
    // VL-2: bind the bytes to the manifest's committed fingerprint so a
    // post-open rollback of blocks/<uuid> cannot be re-signed as current.
    let block_file =
        read_verified_block_file(folder, &open.manifest.blocks[entry_idx], "share_block")?;

    // Step 3: author check. The on-disk `author_fingerprint` is the
    // BLAKE3-derived 16-byte fingerprint of the author's canonical
    // contact-card bytes (§6). We re-derive it from the supplied
    // `author_card` and compare. Mismatch → NotAuthor.
    let author_card_bytes = author_card.to_canonical_cbor()?;
    let author_fp = fingerprint(&author_card_bytes);
    if author_fp != block_file.author_fingerprint {
        return Err(VaultError::NotAuthor {
            expected: block_file.author_fingerprint,
            got: author_fp,
        });
    }

    // Step 4: PR-B single-owner restriction. The decrypt at step 7 of
    // `rewrite_block_with_recipients` (`rekey/mod.rs`) uses
    // `open.identity.{x25519_sk, ml_kem_768_sk}` as the reader-side
    // decap material while passing `author_fp` as the reader-side
    // fingerprint into `decrypt_block`. That pairing is
    // sound only when the calling owner IS the author. A mismatched
    // (open.identity, author_card) tuple would yield a cryptic
    // KemError or AeadFailure deep in the decrypt path; surfacing
    // `NotAuthor` up-front keeps the failure mode unambiguous.
    //
    // TODO(share-as-fork): the "share-as-fork" path (decrypt-as-non-
    // author-recipient → mint a fresh authored block under the caller's
    // own identity) is a future PR that lifts this restriction. When
    // that PR lands, the reader-side fingerprint passed into
    // `decrypt_block` at that step 7 must change from `author_fp` to
    // the calling owner's fingerprint (the fingerprint of
    // `open.owner_card`),
    // and this `contact_uuid == user_uuid` guard must be replaced with a
    // path-selector argument distinguishing "extend recipients in place"
    // (current behaviour) from "fork into a new authored block" (new
    // behaviour). Grep for `share-as-fork` to find the touchpoints.
    if author_card.contact_uuid != open.identity.user_uuid {
        return Err(VaultError::NotAuthor {
            expected: block_file.author_fingerprint,
            got: author_fp,
        });
    }

    // (No SK→PK cross-check today: the crypto::sig module does not
    // expose "derive PK from SK" entry points, and ML-DSA-65's PK is
    // not a trivial scalarmult of the SK seed. A mismatched
    // (author_card, author_sk_*) tuple would surface on the next
    // `open_vault` as a hybrid-signature verification failure
    // ([`VaultError::Manifest`] / [`VaultError::Block`]). Adding a
    // pre-flight cross-check is a future enhancement gated on
    // crypto::sig growing the relevant accessors.)

    // Step 5: duplicate-recipient check. The new recipient's
    // fingerprint must not already appear in the wire-level recipient
    // table. Linear scan: the table is small (handful of recipients in
    // the typical case).
    let new_recipient_card_bytes = new_recipient.to_canonical_cbor()?;
    let new_recipient_fp = fingerprint(&new_recipient_card_bytes);
    if block_file
        .recipients
        .iter()
        .any(|w| w.recipient_fingerprint == new_recipient_fp)
    {
        return Err(VaultError::RecipientAlreadyPresent);
    }

    // Step 6: resolve every existing wrap to its supplying card. We
    // build a (fingerprint → card) lookup once and walk the wrap list
    // in wire order so the new recipient set preserves the existing
    // order with the new recipient appended (the encoder sorts on
    // emit, so in-memory order doesn't affect the on-disk bytes — but
    // it keeps the in-memory shape stable across debug prints).
    //
    // The caller is responsible for assembling `existing_recipient_cards`
    // to cover every recipient currently in the block's wire-level
    // recipient table — INCLUDING the author if the author is also a
    // recipient. The orchestrator does NOT implicitly add `author_card`:
    // a wrap whose fingerprint isn't matched by the supplied list
    // surfaces as `VaultError::MissingRecipientCard` (loud, typed). The
    // shape mirrors `save_block` where the caller passes the recipient
    // list verbatim.
    let mut card_lookup: Vec<(crate::identity::fingerprint::Fingerprint, &ContactCard)> =
        Vec::with_capacity(existing_recipient_cards.len());
    for c in existing_recipient_cards {
        let fp = fingerprint(&c.to_canonical_cbor()?);
        card_lookup.push((fp, c));
    }
    // Resolve each on-wire wrap to a supplying card.
    let mut existing_cards_in_order: Vec<&ContactCard> =
        Vec::with_capacity(block_file.recipients.len());
    for wrap in &block_file.recipients {
        let card = card_lookup
            .iter()
            .find(|(fp, _)| *fp == wrap.recipient_fingerprint)
            .map(|(_, c)| *c)
            .ok_or(VaultError::MissingRecipientCard {
                fingerprint: wrap.recipient_fingerprint,
            })?;
        existing_cards_in_order.push(card);
    }

    // Steps 7–18: build the final recipient set (existing in wire order +
    // the new recipient appended) and delegate to the shared re-key engine.
    let mut final_uuids = open.manifest.blocks[entry_idx].recipients.clone();
    final_uuids.push(new_recipient.contact_uuid);

    let mut final_cards: Vec<&ContactCard> = existing_cards_in_order;
    final_cards.push(new_recipient);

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
            card_to_persist: Some((
                &new_recipient_card_bytes,
                RecipientUuid::new(new_recipient.contact_uuid),
            )),
            device_uuid,
            now_ms,
        },
        rng,
    )
}
