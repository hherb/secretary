//! `commit_with_decisions` — disk-mutation half of the C.1.1b merge
//! commit path. Re-verifies the on-disk vault from the caller's
//! already-unlocked identity (no KDF re-run), re-checks the manifest
//! envelope hash for TOCTOU freshness, applies decisions via
//! [`super::apply_decisions`], re-encrypts every diverging block with a
//! fresh AEAD nonce, builds + signs a new manifest, and atomically
//! writes block-first manifest-last per design doc §D6 / option (d).
//!
//! Per-file atomicity is delivered by [`crate::vault::io::write_atomic`]
//! (rename-on-`persist` via `tempfile`). Multi-file atomicity is NOT a
//! filesystem primitive — the manifest write is the commit point; pre-
//! manifest crashes are detected on the next `open_vault` and recovered
//! via re-running `sync_once → prepare_merge → commit_with_decisions`.
//! CRDT idempotence guarantees the retried convergence reaches the same
//! final state, up to the clock of a record a `KeepLocal` decision writes:
//! that is a new edit, made at the retry's `now_ms`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rand_core::OsRng;

use crate::crypto::aead;
use crate::sync::bundle::compute_manifest_hash;
use crate::sync::commit::apply_decisions;
use crate::sync::commit::block_rewrite::{
    rewrite_one_block, written_block_clocks, NewBlockEntry, OwnerKeyBag,
};
use crate::sync::draft::{DraftMerge, VetoDecision};
use crate::sync::error::SyncError;
use crate::sync::state::SyncState;
use crate::unlock::UnlockedIdentity;
use crate::vault::conflict::{conflict_to_vault_error, tick_for_device};
use crate::vault::io::write_atomic;
use crate::vault::orchestrators::MANIFEST_FILENAME;
use crate::vault::session_state::verify_vault_state_for_merge;
use crate::vault::{encode_manifest_file, sign_manifest, ManifestHeader};

/// Atomic commit of a merged + decided vault state.
///
/// Re-verifies the vault from the already-unlocked `identity` via
/// [`crate::vault::verify_vault_state`]'s checks (manifest hybrid signature,
/// owner-card key binding, KDF cross-check, and `verify_block_fingerprints`
/// per design §D6, skipping the blocks the merged trash removes and excusing
/// no other absence (#788); no password, no Argon2id), re-hashes the on-disk
/// manifest envelope for TOCTOU freshness against `draft.manifest_hash`,
/// applies the caller's [`VetoDecision`] slice via `apply_decisions`,
/// re-encrypts every diverging block with a fresh AEAD nonce, its merged
/// `block_name` and `unknown` map, and its written clock (the fold's, plus
/// one for `draft.merging_device` on an adopted block a keep-local changes;
/// crypto-design §11.2 "Writing a merge"), BLAKE3-fingerprints the new
/// bytes, builds a new manifest body (updated `BlockEntry.fingerprint` /
/// `block_name` / `vector_clock_summary` / `last_mod_ms` plus the
/// manifest-level `vector_clock`, which is `draft.post_merge_clock` plus
/// one for `draft.merging_device` per crypto-design §10, with
/// `draft.merged_trash` as its trash and every block that trash holds
/// dropped from `blocks`, §11.6), hybrid-signs the manifest, and atomically
/// writes block-first then manifest-last.
///
/// On success, returns the new [`SyncState`], whose clock is the written
/// manifest clock, for the caller to persist into the OS keystore.
///
/// # Errors
///
/// - [`SyncError::EvidenceStale`] — the on-disk manifest changed
///   between [`crate::sync::prepare_merge`] and this call. The disk is
///   untouched; caller retries from [`crate::sync::sync_once`].
/// - [`SyncError::MissingVetoDecision`] / [`SyncError::UnknownVetoDecision`]
///   / [`SyncError::DuplicateVetoDecision`] — propagated from
///   `apply_decisions` when `decisions` does not form a bijection with
///   `draft.vetoes`.
/// - [`SyncError::InvalidArgument`] — structural mismatch between
///   `draft` and the on-disk manifest (a `block_uuid` in
///   `draft.plan.diverging_blocks` missing from `draft.per_block_clocks`
///   / `draft.per_block_meta` / `draft.per_block_records` or from the
///   verified on-disk manifest), a draft that rewrites a block its merged
///   trash removes, or an added entry (§11.7) for a block the verified
///   manifest already lists, the merged trash holds, or the plan does not
///   name. Each is refused before any file is written.
/// - [`SyncError::Vault`] — wraps any re-verification, AEAD encrypt,
///   encoding, signing, or `write_atomic` failure.
///
/// # Crash recovery (design §D6 / option (d))
///
/// If interrupted between a block write and the manifest write, the
/// next `open_vault` will fire
/// [`crate::vault::VaultError::BlockFingerprintMismatch`]. The caller
/// surfaces this and re-runs
/// `sync_once → prepare_merge → commit_with_decisions`. CRDT
/// idempotence guarantees the retried convergence reaches the same
/// final state, up to the clock of a record a `KeepLocal` decision writes
/// (the retry's `now_ms`).
pub fn commit_with_decisions(
    vault_folder: &Path,
    identity: &UnlockedIdentity,
    draft: DraftMerge,
    decisions: Vec<VetoDecision>,
    now_ms: u64,
) -> Result<SyncState, SyncError> {
    // Step 1: re-verify the vault from the unlocked identity.
    // verify_vault_state re-verifies the manifest signature AND runs
    // verify_block_fingerprints (D6 gate) so a commit-in-progress crash
    // from a prior call surfaces as VaultError::BlockFingerprintMismatch
    // here rather than producing a silently inconsistent state.
    //
    // A block still in `draft.merged_trash` leaves `blocks` (crypto-design
    // §11.6): its file is not checked, since the device that trashed it may
    // have moved it to `trash/` already.
    let trashed_by_merge: BTreeSet<[u8; 16]> =
        draft.merged_trash.iter().map(|t| t.block_uuid).collect();
    let verified = verify_vault_state_for_merge(vault_folder, identity, &trashed_by_merge)
        .map_err(SyncError::Vault)?;

    // Step 2: TOCTOU freshness re-check. Read the manifest envelope
    // bytes off disk, BLAKE3-hash them, compare with the hash captured
    // by prepare_merge. verify_vault_state already authenticated the
    // on-disk bytes; this raw re-read can race a concurrent writer
    // between step 1's verify and this call, but either way we hash
    // whatever the current bytes are and compare.
    let manifest_path = vault_folder.join(MANIFEST_FILENAME);
    let envelope_bytes = std::fs::read(&manifest_path).map_err(|e| {
        SyncError::Vault(crate::vault::VaultError::Io {
            context: "failed to read manifest envelope for freshness re-check",
            source: e,
        })
    })?;
    if compute_manifest_hash(&envelope_bytes) != draft.manifest_hash {
        return Err(SyncError::EvidenceStale);
    }

    // Step 3: apply caller decisions. Bijection check + per-decision
    // KeepLocal resurrection. Errors surface as Missing/Unknown VetoDecision
    // before any disk writes happen.
    let post_decision_records = apply_decisions(&draft, &decisions, now_ms)?;

    // §10 (#744): the written clock is the merged clock plus one for the
    // merging device. This is the last change to the clock, so a caller's
    // fold into `post_merge_clock` cannot absorb the tick, and it runs
    // before step 5 so an overflow fails before any file is written.
    let written_clock = tick_for_device(draft.post_merge_clock.clone(), draft.merging_device)
        .map_err(|e| SyncError::Vault(conflict_to_vault_error(e)))?;

    // §11.2 "Writing a merge" (#759): each block's written clock, computed
    // before any file is written so an overflow cannot leave a partial commit.
    let block_clocks = written_block_clocks(&draft, &post_decision_records)?;

    // Step 4: derive owner sender + recipient keys once. The golden
    // single-owner v1 model means author == recipient; the recipient
    // list contains exactly the owner, mirroring save_block / share_block.
    let bag = OwnerKeyBag::derive(&identity.identity, &verified.owner_card)?;

    // A block the merge rewrites must survive it: one still in the merged
    // trash would be written and then dropped from `blocks`.
    if let Some(block_uuid) = draft
        .plan
        .diverging_blocks
        .iter()
        .find(|b| trashed_by_merge.contains(*b))
    {
        return Err(SyncError::InvalidArgument {
            detail: format!("draft rewrites block {block_uuid:02x?}, which its trash removes"),
        });
    }

    // The manifest the merge writes over: the verified one, plus the entry of
    // each block new to this device (crypto-design §11.7), which the merge
    // carries from the copy it came from. Each must name a planned block
    // neither the verified manifest's `blocks` nor the merged trash holds
    // (a block live beat the trash for is carried too, §11.6); checked before
    // any write, since a repeated `block_uuid` would otherwise surface only
    // at signing, after the block files were written.
    let mut base_manifest = verified.manifest.clone();
    for (block_uuid, meta) in &draft.per_block_meta {
        let Some(entry) = &meta.added_entry else {
            continue;
        };
        let known = verified
            .manifest
            .blocks
            .iter()
            .any(|b| b.block_uuid == *block_uuid)
            || trashed_by_merge.contains(block_uuid);
        if entry.block_uuid != *block_uuid
            || known
            || !draft.plan.diverging_blocks.contains(block_uuid)
        {
            return Err(SyncError::InvalidArgument {
                detail: format!(
                    "draft adds block {block_uuid:02x?}, which the manifest cannot take"
                ),
            });
        }
        base_manifest.blocks.push(entry.clone());
    }

    // Step 5: per-affected-block re-encrypt + atomic write. Block-first
    // ordering — the manifest write is the commit point (D6).
    let mut rng = OsRng;
    let mut new_block_entries: BTreeMap<[u8; 16], NewBlockEntry> = BTreeMap::new();
    for block_uuid in &draft.plan.diverging_blocks {
        let new_entry = rewrite_one_block(
            vault_folder,
            &mut rng,
            &base_manifest,
            &bag,
            *block_uuid,
            &block_clocks,
            &draft,
            &post_decision_records,
            now_ms,
        )?;
        new_block_entries.insert(*block_uuid, new_entry);
    }

    // Step 6: build the new manifest body. Copy the cached manifest,
    // replace top-level vector_clock, update each affected block's
    // BlockEntry with the new fingerprint + block_name + per-block clock +
    // last_mod_ms.
    let mut new_manifest = base_manifest;
    new_manifest.vector_clock = written_clock.clone();
    for entry in new_manifest.blocks.iter_mut() {
        if let Some(new) = new_block_entries.get(&entry.block_uuid) {
            entry.fingerprint = new.fingerprint;
            entry.block_name = new.block_name.clone();
            entry.last_mod_ms = now_ms;
            entry.vector_clock_summary = new.vector_clock.clone();
        }
    }

    // #401, #783: apply the reconciled trash list. `prepare_merge` already
    // resolved every live-vs-trash collision (crypto-design §11.6) and
    // removed from it every entry a live block beat, so each block it holds
    // leaves `blocks` and the signed manifest stays well-formed (disjoint
    // blocks/trash). commit never moves or deletes block *files*; the
    // open-time sweeps relocate trashed and destroy purged ciphertext.
    new_manifest
        .blocks
        .retain(|b| !trashed_by_merge.contains(&b.block_uuid));
    new_manifest.trash = draft.merged_trash.clone();

    // Step 7: sign + encode + atomic-write the manifest. The manifest
    // header preserves vault_uuid + created_at_ms from the prior
    // envelope; only last_mod_ms advances.
    let new_header = ManifestHeader {
        vault_uuid: verified.manifest_file.header.vault_uuid,
        created_at_ms: verified.manifest_file.header.created_at_ms,
        last_mod_ms: now_ms,
    };
    let aead_nonce = aead::random_nonce(&mut rng);
    let new_manifest_file = sign_manifest(
        new_header,
        &new_manifest,
        &identity.identity_block_key,
        &aead_nonce,
        bag.owner_fp,
        &bag.owner_ed_sk,
        &bag.owner_pq_sk,
    )
    .map_err(crate::vault::VaultError::from)?;
    let manifest_bytes =
        encode_manifest_file(&new_manifest_file).map_err(crate::vault::VaultError::from)?;
    write_atomic(&manifest_path, &manifest_bytes).map_err(|e| {
        SyncError::Vault(crate::vault::VaultError::Io {
            context: "failed to write manifest during commit",
            source: e,
        })
    })?;

    let vault_uuid = draft.vault_uuid;
    // Drop `draft` and `bag` explicitly so secret-bearing fields wipe
    // on drop in source order. `draft` holds plaintext `Record`s with
    // `SecretString`/`SecretBytes` field values that wipe via their own
    // `ZeroizeOnDrop`; `bag` holds Ed25519 + ML-DSA-65 secrets that
    // wipe via `Sensitive` / `MlDsa65Secret`.
    drop(draft);
    drop(bag);

    SyncState::new(vault_uuid, written_clock)
}
