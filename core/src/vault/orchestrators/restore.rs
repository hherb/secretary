//! [`restore_block`]: bring the most recent trashed copy of a block back.

use std::path::{Path, PathBuf};

use rand_core::{CryptoRng, RngCore};

use zeroize::Zeroize as _;

use crate::crypto::hash::hash as blake3_hash;
use crate::crypto::kem::{self, MlKem768Secret};
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::MlDsa65Public;
use crate::identity::fingerprint::fingerprint;

use super::*;
use crate::vault::session_state::ensure_manifest_unchanged_on_disk;
use crate::vault::{block, io};
use crate::vault::{BlockEntry, VaultError};

/// Restore the most recent trashed copy of a block; purge older copies.
///
/// See `docs/vault-format.md` §7.1 "Restoring a block" for the normative
/// sequence. Mirrors that flow:
///
/// 1. Reject if `block_uuid` is live in `manifest.blocks` →
///    [`VaultError::BlockUuidAlreadyLive`].
/// 2. Scan `trash/` for files matching `<uuid>.cbor.enc.<unix-millis>`.
///    Parse each suffix as `u64`; reject ill-formed suffixes as
///    integrity failures.
/// 3. Pick the file whose suffix **equals** the signed
///    `TrashEntry.tombstoned_at_ms` as the *restore target* (#205 — the
///    suffix is unauthenticated filename metadata, so selection must
///    bind to the signed value, not the largest suffix); all other
///    matches are *purge targets*. No matching `TrashEntry`, or an empty
///    match list → [`VaultError::BlockNotInTrash`]; a `TrashEntry`
///    present with files but none matching its `tombstoned_at_ms` →
///    [`VaultError::RestoreTargetMissing`].
/// 4. Read the restore target's bytes; decode + AEAD-decrypt +
///    hybrid-verify against the owner's pubkeys + IBK + owner reader
///    keys. Failure → [`VaultError::RestoreVerificationFailed`]. The
///    manifest and `trash/` are NOT modified on this path.
/// 5. Resolve `recipient_fingerprint` → `contact_uuid` for every wrap
///    in the file's recipient table by matching against the owner's
///    fingerprint first, then scanning `contacts/*.card` for the
///    rest. Unresolved → [`VaultError::MissingRecipientCard`]. Trash
///    file and manifest still untouched.
/// 6. Copy the restore target's verified bytes to `blocks/<uuid>.cbor.enc`
///    (atomic write), keeping the trash file for merges that still need
///    it (crypto-design §11.6). Point of no easy return.
/// 7. Best-effort `remove_file` every purge target. Individual
///    failures are swallowed — the block is already live.
/// 8. Build the new [`BlockEntry`] from the decrypted file + resolved
///    contact_uuids. `vector_clock_summary` is preserved verbatim
///    (sync correctness). `last_mod_ms` = `now_ms`.
/// 9. Append the new entry to `open.manifest.blocks`; drop the
///    matching `TrashEntry` from `open.manifest.trash`.
/// 10. Tick `open.manifest.vector_clock` for `device_uuid`.
/// 11. Re-sign manifest with a fresh AEAD nonce; atomic-write.
/// 12. Refresh `open.manifest_file` in place.
pub fn restore_block(
    folder: &Path,
    open: &mut OpenVault,
    block_uuid: [u8; 16],
    device_uuid: [u8; 16],
    now_ms: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), VaultError> {
    ensure_manifest_unchanged_on_disk(folder, &open.manifest_file)?; // #101

    // Step 1: live-collision check. Restore on a UUID that is currently
    // live in manifest.blocks would produce a duplicate entry; the
    // caller MUST trash the live copy first.
    if open
        .manifest
        .blocks
        .iter()
        .any(|b| b.block_uuid == block_uuid)
    {
        return Err(VaultError::BlockUuidAlreadyLive { block_uuid });
    }

    // Step 1a (#399): fail fast on a purged block BEFORE any trash/ scan.
    // The TrashEntry lookup is a pure in-memory scan of `open.manifest.trash`,
    // so it is cheap to run here; a purged entry's ciphertext is permanently
    // gone, so there is nothing to read, verify, or restore. Ordered AFTER the
    // Step 1 live-collision check so `BlockUuidAlreadyLive` still wins if a
    // uuid were somehow both live and purged. Step 3 below re-runs the same
    // in-memory `find` to extract `expected_ts`/`committed_fp` (a second scan
    // is negligible) and still returns `BlockNotInTrash` when absent.
    if open
        .manifest
        .trash
        .iter()
        .any(|t| t.block_uuid == block_uuid && t.purged_at_ms.is_some())
    {
        return Err(VaultError::BlockPurged { block_uuid });
    }

    // Step 2: scan trash/ for matches of `<uuid>.cbor.enc.<u64>`.
    let trash_dir = folder.join(TRASH_SUBDIR);
    let uuid_hex = format_uuid_hyphenated(&block_uuid);
    let prefix = format!("{uuid_hex}.cbor.enc.");
    let mut matches: Vec<(u64, PathBuf)> = Vec::new();
    if trash_dir.exists() {
        for entry in std::fs::read_dir(&trash_dir).map_err(|e| VaultError::Io {
            context: "restore_block: failed to read_dir trash/",
            source: e,
        })? {
            let entry = entry.map_err(|e| VaultError::Io {
                context: "restore_block: failed to iterate trash/ entry",
                source: e,
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(suffix) = name.strip_prefix(&prefix) else {
                continue;
            };
            // Spec §7 grammar: `<unix-millis>` is the canonical decimal
            // ASCII representation of a u64 (no leading `+`, no leading
            // zeros except for `0` itself). We `continue` rather than
            // error on non-canonical entries so a single junk filename
            // alongside a valid one cannot wedge restore (DoS
            // resistance — a buggy peer client or filesystem cruft on a
            // shared sync folder must not deny the legitimate
            // restore). Correctness is still gated by the §6.1 hybrid
            // verify on the file whose suffix equals the signed
            // `TrashEntry.tombstoned_at_ms` (selected in step 3, verified
            // in step 4).
            //
            // Note: `u64::from_str` already rejects `+`-prefixed and
            // sign-bearing forms, but accepts leading-zero forms
            // (`"007"` → 7). The `to_string() == suffix` check pins
            // canonical decimal form.
            let Ok(ts) = suffix.parse::<u64>() else {
                continue;
            };
            if ts.to_string() != suffix {
                continue;
            }
            matches.push((ts, path));
        }
    }
    // Step 3: bind selection to the signed TrashEntry.tombstoned_at_ms.
    // The authentic trashed file's filename suffix EQUALS this signed
    // value by construction — trash_block writes the file
    // `<uuid>.cbor.enc.<now_ms>` and the TrashEntry {tombstoned_at_ms:
    // now_ms} in the same operation. The suffix alone is unauthenticated
    // filename metadata an attacker with write access to trash/ can forge;
    // selecting the largest suffix would let a planted older-but-owner-
    // signed copy with a larger suffix be restored (authentic-but-stale
    // rollback, #205). We therefore select by EQUALITY to the signed
    // timestamp, not by largest suffix.
    //
    // The §7.1 contract pairs the file and the manifest entry; a
    // disagreement is an integrity failure. Error precedence:
    //   - no signed TrashEntry            → BlockNotInTrash (as before)
    //   - signed entry, but no trash file → BlockNotInTrash (as before)
    //   - signed entry, files present, but none with suffix == signed ts
    //                                     → RestoreTargetMissing (#205)
    //
    // The §6.1 hybrid-verify at step 4 still independently rejects a
    // tampered selected file; this step adds the freshness binding that
    // verification alone cannot provide (an authentic-but-stale file
    // verifies fine — authenticity is not currency).
    let (expected_ts, committed_fp) = match open
        .manifest
        .trash
        .iter()
        .find(|t| t.block_uuid == block_uuid)
    {
        Some(entry) => (entry.tombstoned_at_ms, entry.fingerprint),
        None => return Err(VaultError::BlockNotInTrash { block_uuid }),
    };
    let blocks_dir = folder.join(BLOCKS_SUBDIR);
    let target = blocks_dir.join(format!("{uuid_hex}.cbor.enc"));

    // Determine the restore SOURCE. Normally the authentic file lives in trash/
    // (suffix == the signed tombstoned_at_ms). But a prior restore_block that
    // renamed the file into blocks/ (step 6 did, until #783 made it a copy)
    // then crashed before the manifest
    // write (step 11) leaves the manifest still listing the signed TrashEntry
    // while trash/ has no matching file — a state that used to fail
    // `BlockNotInTrash` on retry (#351). Detect that and RESUME from the live
    // blocks/ file, but ONLY when the signed content commitment
    // (`TrashEntry.fingerprint`, #293) is present and the on-disk bytes hash to
    // it — so an attacker who plants an arbitrary blocks/ file cannot force a
    // bogus resume. The §6.1 hybrid-verify below still runs on the bytes either
    // way.
    let (source_path, resume_from_blocks, purge_targets): (PathBuf, bool, Vec<PathBuf>) =
        if let Some(restore_path) = matches
            .iter()
            .find(|(ts, _)| *ts == expected_ts)
            .map(|(_, p)| p.clone())
        {
            // Purge = every other match (older stale copies AND larger-suffix
            // attacker plants).
            let purge = matches
                .iter()
                .filter(|(ts, _)| *ts != expected_ts)
                .map(|(_, p)| p.clone())
                .collect();
            (restore_path, false, purge)
        } else if matches.is_empty() && committed_fp.is_some() && target.is_file() {
            (target.clone(), true, Vec::new())
        } else if matches.is_empty() {
            return Err(VaultError::BlockNotInTrash { block_uuid });
        } else {
            return Err(VaultError::RestoreTargetMissing {
                block_uuid,
                expected_tombstoned_at_ms: expected_ts,
            });
        };

    // Step 4: read + decode + AEAD-decrypt + hybrid-verify. Defense in
    // depth: if an attacker with write access to trash/ (or, on the resume
    // path, blocks/) planted a tampered file, we want to reject before any
    // manifest mutation.
    let bytes = std::fs::read(&source_path).map_err(|e| VaultError::Io {
        context: "restore_block: failed to read restore-source file",
        source: e,
    })?;

    // BLAKE3-256 of the restore-target bytes — computed once and reused for
    // both the #293 content-commitment check (below) and the rebuilt
    // `BlockEntry.fingerprint` (step 8). rename is a move, not a rewrite, so
    // this equals the on-disk hash after the file is restored into blocks/.
    let restored_fp: [u8; 32] = *blake3_hash(&bytes).as_bytes();

    // #293: content-freshness binding. If the signed TrashEntry commits to a
    // BLAKE3-256 of the trashed bytes (captured at trash_block), the selected
    // file's bytes MUST hash to it. This rejects an in-place overwrite of the
    // suffix-matching file with a genuinely-owner-signed but OLDER copy —
    // authenticity is not currency, so the §6.1 hybrid-verify below cannot
    // catch it, and #205's suffix-equality does not defend it. The check runs
    // before any rename/purge, so the manifest and trash/ stay untouched on
    // reject. `None` = legacy entry (pre-#293) → fall through to the existing
    // suffix-equality + hybrid-verify path.
    if let Some(committed_fp) = committed_fp {
        if restored_fp != committed_fp {
            return Err(VaultError::RestoreVerificationFailed {
                block_uuid,
                detail: "content commitment mismatch: trashed file bytes do not \
                         match the signed TrashEntry.fingerprint"
                    .to_string(),
            });
        }
    }

    let block_file =
        block::decode_block_file(&bytes).map_err(|e| VaultError::RestoreVerificationFailed {
            block_uuid,
            detail: format!("decode: {e}"),
        })?;

    // Owner-side reader + sender keys. The vault owner is always the
    // block author in v1 (save_block is owner-only), and the restorer
    // is always the owner — so sender_* and reader_* both reference
    // the owner card / owner identity.
    let owner_pk_bundle = open.owner_card.pk_bundle_bytes()?;
    let owner_fp = fingerprint(&open.owner_card.to_canonical_cbor()?);
    // Owner's *own* keys, not trashed-file bytes — internal-state parse
    // failure routes via `VaultError::Sig` / `VaultError::Block(BlockError::Kem(..))`,
    // not `RestoreVerificationFailed` (which would mislead operators to inspect the file).
    let owner_pq_pk = MlDsa65Public::from_bytes(&open.owner_card.ml_dsa_65_pk)?;
    let mut x_sk_bytes = *open.identity.x25519_sk.expose();
    let owner_x_sk: kem::X25519Secret = Sensitive::new(x_sk_bytes);
    x_sk_bytes.zeroize();
    let owner_pq_sk_reader = MlKem768Secret::from_bytes(open.identity.ml_kem_768_sk.expose())
        .map_err(block::BlockError::from)?;
    let plaintext = block::decrypt_block(
        &block_file,
        &owner_fp,
        &owner_pk_bundle,
        &open.owner_card.ed25519_pk,
        &owner_pq_pk,
        &owner_fp,
        &owner_pk_bundle,
        &owner_x_sk,
        &owner_pq_sk_reader,
    )
    .map_err(|e| VaultError::RestoreVerificationFailed {
        block_uuid,
        detail: format!("decrypt/verify: {e}"),
    })?;

    // Cross-check the file header's block_uuid against the requested
    // uuid: filename ↔ payload mismatch is an integrity failure.
    if block_file.header.block_uuid != block_uuid {
        return Err(VaultError::RestoreVerificationFailed {
            block_uuid,
            detail: format!(
                "file header block_uuid {:?} does not match requested {:?}",
                block_file.header.block_uuid, block_uuid
            ),
        });
    }

    // Step 5: resolve recipient_fingerprint → contact_uuid (shared with
    // repair_vault — see resolve_recipient_uuids).
    let recipients_uuids =
        resolve_recipient_uuids(folder, &open.owner_card, &block_file.recipients)?;

    // Step 6: copy the verified bytes of trash/<uuid>.cbor.enc.<ts> to
    // blocks/<uuid>.cbor.enc (atomic write), keeping the trash file. A
    // device that has not yet merged this restore still carries the trash
    // entry, and a later merge reads that file's signed clock to decide the
    // collision (crypto-design §11.6, #783): a rename would lose it for good
    // once the restored block is edited. From here on, all errors are
    // best-effort recovery: the block is on disk live, and the manifest
    // update is the last step. On the #351 resume path the file is already
    // in blocks/ (a pre-#783 run moved it), so we skip this and go straight to
    // the manifest update the earlier run never reached.
    if !resume_from_blocks {
        std::fs::create_dir_all(&blocks_dir).map_err(|e| VaultError::Io {
            context: "restore_block: failed to create blocks/ subdirectory",
            source: e,
        })?;
        io::write_atomic(&target, &bytes).map_err(|e| VaultError::Io {
            context: "restore_block: copy trash/ → blocks/",
            source: e,
        })?;
    }

    // Step 7: best-effort purge of older trashed copies. Individual
    // failures are swallowed — the restore already succeeded; a left-
    // over older copy is only a retention-window cleanup item.
    for p in &purge_targets {
        let _ = std::fs::remove_file(p);
    }

    // Step 8: build the new BlockEntry. fingerprint is BLAKE3-256 of
    // the bytes we just verified, which are the bytes step 6 wrote.
    //
    // `unknown` is reset to empty. This is intentional but not
    // free-of-tradeoff: the project's CBOR "unknown-keys" forward-
    // compat invariant says decoders preserve unrecognized keys on
    // round-trip — yet on restore we have no source of unknown keys
    // to preserve. The trashed-block side carries nothing into
    // `TrashEntry` (which is a fixed-shape tombstone, not a BlockEntry
    // archive), and we cannot reconstruct the pre-trash
    // `BlockEntry.unknown` from the encrypted block file alone (the
    // block file does not duplicate the manifest's BlockEntry
    // fields). A future v2 client that wrote signed-metadata unknowns
    // onto BlockEntry would see those unknowns lost across a v1
    // trash → restore cycle — acceptable for v1 because v1 does not
    // populate this map in any code path, and the spec explicitly
    // documents trash → restore as a continuation of the block's
    // *content* lineage, not of its manifest-side metadata.
    //
    // fingerprint reuses `restored_fp` (BLAKE3-256 of the same `bytes`,
    // computed once above): the restored block commits to exactly the bytes
    // the #293 check validated against the signed `TrashEntry.fingerprint`.
    let new_entry = BlockEntry {
        block_uuid,
        block_name: plaintext.block_name.clone(),
        fingerprint: restored_fp,
        recipients: recipients_uuids,
        vector_clock_summary: block_file.header.vector_clock.clone(),
        suite_id: block_file.header.suite_id,
        created_at_ms: block_file.header.created_at_ms,
        last_mod_ms: now_ms,
        unknown: std::collections::BTreeMap::new(),
    };

    // Step 9: append + drop the TrashEntry. retain keeps order stable
    // for the unaffected entries.
    open.manifest.blocks.push(new_entry);
    open.manifest.trash.retain(|t| t.block_uuid != block_uuid);

    // Step 10: tick the manifest-level vector clock. The per-block
    // clock is NOT touched — that's the whole point of preserving
    // vector_clock_summary in step 8 (sync correctness).
    tick_clock(&mut open.manifest.vector_clock, &device_uuid)?;

    // Step 11: re-sign manifest with fresh AEAD nonce + atomic-write.
    // Shared re-sign tail (#377); mirrors trash_block / save_block.
    let new_manifest_file = resign_and_write_manifest(
        folder,
        &open.manifest,
        &open.identity,
        &open.identity_block_key,
        &open.manifest_file.header,
        now_ms,
        open.manifest_file.author_fingerprint,
        rng,
        "restore_block: failed to write manifest.cbor.enc",
    )?;

    // Step 12: refresh in-memory envelope.
    open.manifest_file = new_manifest_file;

    Ok(())
}
