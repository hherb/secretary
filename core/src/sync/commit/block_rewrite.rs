//! Per-block half of [`super::commit_with_decisions`]: the owner key bag,
//! the clock each block is written under, and the re-encrypt + atomic
//! write of one block (moved verbatim from `write.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rand_core::OsRng;
use zeroize::Zeroize;

use crate::crypto::hash::hash as blake3_hash;
use crate::crypto::kem::MlKem768Public;
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{Ed25519Secret, MlDsa65Secret};
use crate::identity::card::ContactCard;
use crate::identity::fingerprint::fingerprint;
use crate::sync::draft::{DraftMerge, RecordId};
use crate::sync::error::SyncError;
use crate::unlock::bundle::IdentityBundle;
use crate::vault::block::VectorClockEntry;
use crate::vault::conflict::{conflict_to_vault_error, tick_for_device};
use crate::vault::io::write_atomic;
use crate::vault::manifest::Manifest;
use crate::vault::orchestrators::{format_uuid_hyphenated, BLOCKS_SUBDIR, BLOCK_FILE_EXTENSION};
use crate::vault::record::Record;
use crate::vault::{
    encode_block_file, encrypt_block, BlockHeader, BlockPlaintext, RecipientPublicKeys,
    FILE_KIND_BLOCK,
};

/// Stash of owner sender + recipient keys derived once per
/// [`super::commit_with_decisions`] call. Holds the typed-wrapped Ed25519 and
/// ML-DSA-65 secret keys (both zeroize on drop via [`Sensitive`] /
/// [`MlDsa65Secret`]), the owner's public key bundle bytes, and the
/// owner contact fingerprint. Pre-parsed ML-KEM-768 public key is kept
/// alongside so the per-block recipient list can borrow it without
/// re-parsing per iteration.
pub(super) struct OwnerKeyBag {
    pub(super) owner_fp: [u8; 16],
    owner_pk_bundle: Vec<u8>,
    pub(super) owner_ed_sk: Ed25519Secret,
    pub(super) owner_pq_sk: MlDsa65Secret,
    owner_ml_kem_pk: MlKem768Public,
    x25519_pk: [u8; 32],
}

impl OwnerKeyBag {
    /// Derive the owner sender + recipient keys from the unlocked identity
    /// bundle and the verified owner card. Mirrors `save_block`'s step-4
    /// owner-key setup. The stack copy of the Ed25519 SK is zeroized
    /// immediately after wrapping in [`Sensitive`] (`[u8; 32]: Copy`
    /// move-residue pattern, per CLAUDE.md memory hygiene).
    pub(super) fn derive(
        bundle: &IdentityBundle,
        owner_card: &ContactCard,
    ) -> Result<Self, SyncError> {
        let owner_card_bytes = owner_card
            .to_canonical_cbor()
            .map_err(crate::vault::VaultError::from)?;
        let owner_fp = fingerprint(&owner_card_bytes);
        let owner_pk_bundle = owner_card
            .pk_bundle_bytes()
            .map_err(crate::vault::VaultError::from)?;
        let mut ed_sk_bytes = *bundle.ed25519_sk.expose();
        let owner_ed_sk: Ed25519Secret = Sensitive::new(ed_sk_bytes);
        ed_sk_bytes.zeroize();
        let owner_pq_sk = MlDsa65Secret::from_bytes(bundle.ml_dsa_65_sk.expose())
            .map_err(crate::vault::VaultError::from)?;
        // KemError → BlockError → VaultError per the existing
        // conversion chain (BlockError::Kem `#[from] KemError`).
        let owner_ml_kem_pk = MlKem768Public::from_bytes(&owner_card.ml_kem_768_pk)
            .map_err(|e| crate::vault::VaultError::from(crate::vault::BlockError::from(e)))?;
        Ok(Self {
            owner_fp,
            owner_pk_bundle,
            owner_ed_sk,
            owner_pq_sk,
            owner_ml_kem_pk,
            x25519_pk: owner_card.x25519_pk,
        })
    }

    /// Recipient list view referencing the bag's owned keys. Single-
    /// owner v1 vault → exactly one recipient, the owner.
    fn recipient_keys(&self) -> Vec<RecipientPublicKeys<'_>> {
        vec![RecipientPublicKeys {
            fingerprint: self.owner_fp,
            pk_bundle: &self.owner_pk_bundle,
            x25519_pk: &self.x25519_pk,
            ml_kem_768_pk: &self.owner_ml_kem_pk,
        }]
    }
}

/// What [`rewrite_one_block`] returns to drive the manifest body update.
pub(super) struct NewBlockEntry {
    pub(super) fingerprint: [u8; 32],
    pub(super) vector_clock: Vec<VectorClockEntry>,
    pub(super) block_name: String,
}

/// The clock each diverging block is written under: the fold's clock, plus
/// one for `draft.merging_device` on a block whose fold adopted one copy
/// whole (`MergedBlockMeta::adopted_copy_clock`) when a decision changed
/// one of its records. The written records then differ from that copy's, so
/// its clock alone would cover two plaintexts (crypto-design §11.2 "Writing
/// a merge", vault-format §6.5.1). A fold that already ticked needs no
/// second tick: its clock is this merge's own.
///
/// `post_decision_records` is what `apply_decisions` returned for `draft`.
pub(super) fn written_block_clocks(
    draft: &DraftMerge,
    post_decision_records: &[Record],
) -> Result<BTreeMap<[u8; 16], Vec<VectorClockEntry>>, SyncError> {
    let merged: BTreeMap<RecordId, &Record> = draft
        .merged_records
        .iter()
        .map(|r| (r.record_uuid, r))
        .collect();
    let changed_records: BTreeSet<RecordId> = post_decision_records
        .iter()
        .filter(|r| merged.get(&r.record_uuid) != Some(r))
        .map(|r| r.record_uuid)
        .collect();
    let changed_blocks: BTreeSet<[u8; 16]> = draft
        .vetoes
        .iter()
        .filter(|v| changed_records.contains(&v.record_id))
        .map(|v| v.block_id)
        .collect();

    let mut clocks = BTreeMap::new();
    for block_uuid in &draft.plan.diverging_blocks {
        let missing = |what: &str| SyncError::InvalidArgument {
            detail: format!("draft.{what} missing block {block_uuid:02x?}"),
        };
        let clock = draft
            .per_block_clocks
            .get(block_uuid)
            .cloned()
            .ok_or_else(|| missing("per_block_clocks"))?;
        let meta = draft
            .per_block_meta
            .get(block_uuid)
            .ok_or_else(|| missing("per_block_meta"))?;
        let clock = if meta.adopted_copy_clock && changed_blocks.contains(block_uuid) {
            tick_for_device(clock, draft.merging_device)
                .map_err(|e| SyncError::Vault(conflict_to_vault_error(e)))?
        } else {
            clock
        };
        clocks.insert(*block_uuid, clock);
    }
    Ok(clocks)
}

/// Re-encrypt a single diverging block: filter `post_decision_records`
/// by the per-block record assignment in the draft, build the
/// [`BlockHeader`] + [`BlockPlaintext`], encrypt + sign, atomic-write
/// the new bytes to `blocks/<uuid>.cbor.enc`. Returns the new
/// BLAKE3-256 fingerprint, the per-block vector clock and the merged
/// `block_name` for the manifest body update.
#[allow(clippy::too_many_arguments)]
pub(super) fn rewrite_one_block(
    vault_folder: &Path,
    rng: &mut OsRng,
    manifest: &Manifest,
    bag: &OwnerKeyBag,
    block_uuid: [u8; 16],
    block_clocks: &BTreeMap<[u8; 16], Vec<VectorClockEntry>>,
    draft: &DraftMerge,
    post_decision_records: &[Record],
    now_ms: u64,
) -> Result<NewBlockEntry, SyncError> {
    // Both lookups are infallible: `written_block_clocks` filled one entry
    // per diverging block and failed on any block missing `per_block_clocks`
    // or `per_block_meta`.
    let block_clock = block_clocks[&block_uuid].clone();
    let meta = &draft.per_block_meta[&block_uuid];
    let record_uuids =
        draft
            .per_block_records
            .get(&block_uuid)
            .ok_or_else(|| SyncError::InvalidArgument {
                detail: format!("draft.per_block_records missing block {block_uuid:02x?}"),
            })?;
    let record_id_set: BTreeSet<RecordId> = record_uuids.iter().copied().collect();
    let records_for_block: Vec<Record> = post_decision_records
        .iter()
        .filter(|r| record_id_set.contains(&r.record_uuid))
        .cloned()
        .collect();

    let existing_entry = manifest
        .blocks
        .iter()
        .find(|b| b.block_uuid == block_uuid)
        .ok_or_else(|| SyncError::InvalidArgument {
            detail: format!("manifest missing block {block_uuid:02x?} after merge"),
        })?;

    let header = BlockHeader {
        magic: crate::version::MAGIC,
        format_version: crate::version::FORMAT_VERSION,
        suite_id: crate::version::SUITE_ID,
        file_kind: FILE_KIND_BLOCK,
        vault_uuid: manifest.vault_uuid,
        block_uuid,
        created_at_ms: existing_entry.created_at_ms,
        last_mod_ms: now_ms,
        vector_clock: block_clock.clone(),
    };
    let plaintext = BlockPlaintext {
        block_version: meta.block_version,
        block_uuid,
        block_name: meta.block_name.clone(),
        schema_version: meta.schema_version,
        records: records_for_block,
        unknown: meta.unknown.clone(),
    };

    let recipients = bag.recipient_keys();
    let block_file = encrypt_block(
        rng,
        &header,
        &plaintext,
        &bag.owner_fp,
        &bag.owner_pk_bundle,
        &bag.owner_ed_sk,
        &bag.owner_pq_sk,
        &recipients,
    )
    .map_err(crate::vault::VaultError::from)?;
    let bytes = encode_block_file(&block_file).map_err(crate::vault::VaultError::from)?;
    let fingerprint = *blake3_hash(&bytes).as_bytes();

    let uuid_hex = format_uuid_hyphenated(&block_uuid);
    let path = vault_folder
        .join(BLOCKS_SUBDIR)
        .join(format!("{uuid_hex}{BLOCK_FILE_EXTENSION}"));
    // Ensure blocks/ exists. The golden vault always has it, but
    // rewriting into a sparser fixture (or a future test that fresh-
    // creates a vault) is supported by mkdir_p semantics here.
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            SyncError::Vault(crate::vault::VaultError::Io {
                context: "failed to create blocks/ subdirectory during commit",
                source: e,
            })
        })?;
    }
    write_atomic(&path, &bytes).map_err(|e| {
        SyncError::Vault(crate::vault::VaultError::Io {
            context: "failed to write block during commit",
            source: e,
        })
    })?;

    Ok(NewBlockEntry {
        fingerprint,
        vector_clock: block_clock,
        block_name: meta.block_name.clone(),
    })
}
