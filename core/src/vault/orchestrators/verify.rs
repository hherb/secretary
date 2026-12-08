//! Read-time verification shared by every open and every post-open block
//! read: block fingerprints against the manifest, the manifest signature and
//! owner-card binding, and the §10 rollback refusal.

use std::path::Path;

use crate::crypto::aead::AEAD_TAG_LEN;
use crate::crypto::hash::hash as blake3_hash;
use crate::crypto::sig::MlDsa65Public;
use crate::identity::card::ContactCard;
use crate::identity::fingerprint::fingerprint;
use crate::unlock::{vault_toml, UnlockedIdentity};

use super::*;
use crate::vault::{block, manifest};
use crate::vault::{BlockEntry, Manifest, ManifestFile, VaultError, VectorClockEntry};

/// Verify each on-disk block file's BLAKE3-256 fingerprint matches the
/// value committed in the manifest's [`BlockEntry::fingerprint`].
///
/// Returns `Ok(())` if every block matches. The first mismatch fires
/// [`VaultError::BlockFingerprintMismatch`] with the failing
/// `block_uuid` plus both fingerprints (the manifest's `expected` and
/// the on-disk-bytes `got`). The mismatch is a typed signal that a
/// partial commit (e.g. a crash between block writes and the manifest
/// write inside `commit_with_decisions`) corrupted the vault — caller
/// recovery is to re-run `sync_once → prepare_merge →
/// commit_with_decisions`, which is convergent under CRDT idempotence.
///
/// Reads one block file per `manifest.blocks` entry; the per-file read
/// buffer dominates allocation (the per-entry `PathBuf` / `String`
/// construction is `O(1)` per block by comparison). The manifest must
/// already be authenticated (envelope signature verified) — this
/// helper does not re-verify it.
///
/// On the I/O failure path, a listed-but-absent `blocks/<uuid>.cbor.enc`
/// file surfaces the UUID-tagged [`VaultError::BlockFileMissing`]
/// (#350/#88). Other I/O failures (permissions, etc.) still surface a
/// generic [`VaultError::Io`] with a static context string that does
/// not carry the failing block's UUID. An absent file for which
/// `excuse_missing(block_uuid)` returns `true` is skipped instead (#788;
/// vault-format §4.3, "Block files at open"); it is asked only on an absence.
///
/// `pub(crate)` because it is only invoked from
/// [`crate::vault::verify_vault_state`] (and so [`open_vault`]); external
/// callers go via their typed error surface.
pub(crate) fn verify_block_fingerprints(
    folder: &Path,
    manifest: &Manifest,
    mut excuse_missing: impl FnMut(&[u8; 16]) -> bool,
) -> Result<(), VaultError> {
    let blocks_dir = folder.join(BLOCKS_SUBDIR);
    for entry in &manifest.blocks {
        let uuid_hex = format_uuid_hyphenated(&entry.block_uuid);
        let block_path = blocks_dir.join(format!("{uuid_hex}{BLOCK_FILE_EXTENSION}"));
        let bytes = match std::fs::read(&block_path) {
            Ok(bytes) => bytes,
            // #788: the caller vouches for this absence; no bytes are trusted.
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && excuse_missing(&entry.block_uuid) =>
            {
                continue
            }
            // #350/#88: a listed-but-absent block gets a typed,
            // uuid-carrying error. Not repairable — see the
            // variant's doc; recovery is a completed sync.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(VaultError::BlockFileMissing {
                    block_uuid: entry.block_uuid,
                })
            }
            Err(e) => {
                return Err(VaultError::Io {
                    context: "failed to read block file for fingerprint check",
                    source: e,
                })
            }
        };
        let got = *blake3_hash(&bytes).as_bytes();
        if got != entry.fingerprint {
            return Err(VaultError::BlockFingerprintMismatch {
                block_uuid: entry.block_uuid,
                expected: entry.fingerprint,
                got,
            });
        }
    }
    Ok(())
}

/// SECURITY (VL-2): read one block file and bind it to the authenticated
/// manifest entry before its bytes are trusted for a read or a re-key.
///
/// [`verify_block_fingerprints`] runs once inside [`open_vault`], but the
/// resulting [`OpenVault`] handle lives for the whole session. A hostile
/// cloud-folder host (threat-model §2.1) can replace `blocks/<uuid>.cbor.enc`
/// with an older but genuinely owner-signed version *after* the open — every
/// later read or re-key would otherwise trust the stale bytes, and a re-key
/// (`share_block`, `revoke_block_recipient`) would re-encrypt and re-sign them
/// as current, laundering a block-level rollback (a rotated-back password, a
/// resurrected revocation) into a freshly signed manifest. Requiring the
/// on-disk bytes to hash to the manifest's committed BLAKE3 fingerprint binds
/// every read to exactly what the authenticated manifest attests; a post-open
/// swap is rejected with [`VaultError::BlockFingerprintMismatch`]. The
/// fingerprint covers the complete file (the §6.1 header included), so the
/// block's own `block_uuid` and `vault_uuid` are transitively bound too.
///
/// This is the single verified-read choke-point every re-key/read path must
/// use; a plain `fs::read` + `decode_block_file` skips the freshness binding.
pub(super) fn read_verified_block_file(
    folder: &Path,
    entry: &BlockEntry,
    context: &'static str,
) -> Result<block::BlockFile, VaultError> {
    let uuid_hex = format_uuid_hyphenated(&entry.block_uuid);
    let block_path = folder
        .join(BLOCKS_SUBDIR)
        .join(format!("{uuid_hex}{BLOCK_FILE_EXTENSION}"));
    let bytes = std::fs::read(&block_path).map_err(|e| VaultError::Io { context, source: e })?;
    let got = *blake3_hash(&bytes).as_bytes();
    if got != entry.fingerprint {
        return Err(VaultError::BlockFingerprintMismatch {
            block_uuid: entry.block_uuid,
            expected: entry.fingerprint,
            got,
        });
    }
    Ok(block::decode_block_file(&bytes)?)
}

/// Shared helper for [`open_vault`] and [`read_vault_manifest`].
///
/// Inputs: the vault folder, pre-read `vault.toml` bytes, the unlocked
/// identity (by reference — no ownership transfer), and an optional
/// `local_highest_clock` for §10 rollback resistance.
///
/// Performs §1 read-order steps 3-8 of `docs/vault-format.md`:
///   - Read + decode the §4.1 manifest envelope.
///   - Load + self-verify the owner contact card; cross-check its
///     `contact_uuid` against the unlocked identity, and the manifest
///     envelope's `author_fingerprint` against the loaded card.
///   - Verify-then-decrypt: §8 hybrid signature on the envelope under
///     the owner card's keys; AEAD-decrypt the manifest body using the
///     caller's Identity Block Key.
///   - Cross-check the body's `owner_user_uuid`, `vault_uuid`, and
///     `kdf_params` against the unlocked identity, the envelope header,
///     and the parsed `vault.toml` respectively.
///   - Optional §10 rollback check against `local_highest_clock`.
///
/// Returns the
/// `(owner_card, manifest_body, manifest_file, manifest_envelope_bytes)`
/// 4-tuple. The trailing `Vec<u8>` is the raw on-disk envelope bytes
/// of `manifest.cbor.enc` as read for decode + verify — callers that
/// need a hash of the verified-on-disk manifest (e.g. C.1.1a's
/// sync_once Concurrent path computing a `ManifestHash` freshness
/// anchor) consume them without re-reading the file. Closing this
/// double-read window prevents a TOCTOU race where a concurrent writer
/// could rewrite the manifest between the verify-decrypt read and a
/// follow-up hash read (issue #80). [`open_vault`] and
/// [`read_vault_manifest`] discard the bytes.
///
/// `pub(crate)` (rather than private) so [`crate::vault::repair_vault`]
/// can perform the same §1 read-order verify-before-decrypt as
/// `open_vault` — the repair path is never a weaker open.
pub(crate) fn read_and_verify_manifest(
    folder: &Path,
    vault_toml_bytes: &[u8],
    unlocked: &UnlockedIdentity,
    local_highest_clock: Option<&[VectorClockEntry]>,
) -> Result<(ContactCard, Manifest, ManifestFile, Vec<u8>), VaultError> {
    // Step 3-4: read + decode the §4.1 manifest envelope.
    let manifest_path = folder.join(MANIFEST_FILENAME);
    let manifest_file_bytes = std::fs::read(&manifest_path).map_err(|e| VaultError::Io {
        context: "failed to read manifest.cbor.enc",
        source: e,
    })?;
    let manifest_file = manifest::decode_manifest_file(&manifest_file_bytes)?;

    // Step 5: load + self-verify the owner contact card. The owner
    // UUID lives inside the IdentityBundle (which the caller already
    // has); using it here avoids a chicken-and-egg with the still-
    // encrypted manifest body.
    let owner_uuid_hex = format_uuid_hyphenated(&unlocked.identity.user_uuid);
    let owner_card_path = folder
        .join(CONTACTS_SUBDIR)
        .join(format!("{owner_uuid_hex}.card"));
    let owner_card_bytes = std::fs::read(&owner_card_path).map_err(|e| VaultError::Io {
        context: "failed to read owner contact card",
        source: e,
    })?;
    let owner_card = ContactCard::from_canonical_cbor(&owner_card_bytes)?;
    owner_card.verify_self()?;

    // Sanity: owner card's UUID matches the IdentityBundle.
    if owner_card.contact_uuid != unlocked.identity.user_uuid {
        return Err(VaultError::OwnerUuidMismatch {
            vault: unlocked.identity.user_uuid,
            found: owner_card.contact_uuid,
        });
    }

    // SECURITY (VL-1): bind the on-disk owner card to the AEAD-authenticated
    // Identity Bundle. `contacts/<owner>.card` sits in the attacker-writable
    // vault folder and is only self-signed, so a hostile cloud host can
    // substitute a card that carries the owner's `contact_uuid` but the
    // attacker's own public keys and re-sign the (unauthenticated) manifest
    // signature suffix under those keys — `verify_self` and the
    // `author_fingerprint` check below both pass for such a card. Requiring
    // every public key to equal the bundle's (the bundle is decrypted under
    // the caller's credential and cannot be forged by the host) means the
    // manifest signature is only ever trusted against the genuine owner keys,
    // and the card cannot become an attacker-controlled KEM recipient for
    // subsequent block writes. These are public keys, so a constant-time
    // compare is unnecessary. See `docs/vault-format.md` §4.3.
    if owner_card.x25519_pk != unlocked.identity.x25519_pk
        || owner_card.ml_kem_768_pk != unlocked.identity.ml_kem_768_pk
        || owner_card.ed25519_pk != unlocked.identity.ed25519_pk
        || owner_card.ml_dsa_65_pk != unlocked.identity.ml_dsa_65_pk
    {
        return Err(VaultError::OwnerCardKeyMismatch);
    }

    // Sanity: manifest envelope's author_fingerprint matches the
    // computed fingerprint of the loaded owner card.
    let owner_fp = fingerprint(&owner_card_bytes);
    if manifest_file.author_fingerprint != owner_fp {
        return Err(VaultError::ManifestAuthorMismatch);
    }

    // Step 6: verify-then-decrypt.
    let pk_pq = MlDsa65Public::from_bytes(&owner_card.ml_dsa_65_pk)?;
    manifest::verify_manifest(&manifest_file, &owner_card.ed25519_pk, &pk_pq)?;

    // Step 7: AEAD-decrypt the manifest body.
    let mut ct_with_tag = Vec::with_capacity(manifest_file.aead_ct.len() + AEAD_TAG_LEN);
    ct_with_tag.extend_from_slice(&manifest_file.aead_ct);
    ct_with_tag.extend_from_slice(&manifest_file.aead_tag);
    let manifest_body = manifest::decrypt_manifest_body(
        &manifest_file.header,
        &ct_with_tag,
        &unlocked.identity_block_key,
        &manifest_file.aead_nonce,
    )?;

    // Sanity: manifest body's owner_user_uuid matches the unlocked
    // identity.
    if manifest_body.owner_user_uuid != unlocked.identity.user_uuid {
        return Err(VaultError::OwnerUuidMismatch {
            vault: unlocked.identity.user_uuid,
            found: manifest_body.owner_user_uuid,
        });
    }

    // §4.3 step 5 cross-check: body.vault_uuid == header.vault_uuid.
    if manifest_body.vault_uuid != manifest_file.header.vault_uuid {
        return Err(VaultError::ManifestVaultUuidMismatch {
            header: manifest_file.header.vault_uuid,
            body: manifest_body.vault_uuid,
        });
    }

    // §4.3 step 6 cross-check: body.kdf_params == vault.toml [kdf].
    let vt_str = std::str::from_utf8(vault_toml_bytes).map_err(|_| {
        VaultError::Unlock(crate::unlock::UnlockError::MalformedVaultToml(
            crate::unlock::vault_toml::VaultTomlError::MalformedToml(
                "vault.toml is not valid UTF-8".to_string(),
            ),
        ))
    })?;
    let vt = vault_toml::decode(vt_str)
        .map_err(|e| VaultError::Unlock(crate::unlock::UnlockError::MalformedVaultToml(e)))?;
    let expected_kdf = manifest::KdfParamsRef {
        memory_kib: vt.kdf.memory_kib,
        iterations: vt.kdf.iterations,
        parallelism: vt.kdf.parallelism,
        salt: vt.kdf.salt,
    };
    if manifest_body.kdf_params != expected_kdf {
        return Err(VaultError::KdfParamsMismatch);
    }

    // Step 8: §10 rollback resistance.
    ensure_not_rollback(local_highest_clock, &manifest_body.vector_clock)?;

    Ok((
        owner_card,
        manifest_body,
        manifest_file,
        manifest_file_bytes,
    ))
}

/// §10 rollback refusal shared by the read-only open path (step 8 above)
/// and the mutating repair path (`repair::repair_vault`'s pre-write
/// gate): a manifest clock strictly dominated by this device's persisted
/// baseline is a rollback. Single constructor for [`VaultError::Rollback`]
/// so the two security-enforcement sites cannot drift; `None` baseline
/// (no history on this device) skips the check per crypto-design §10.
pub(crate) fn ensure_not_rollback(
    local: Option<&[VectorClockEntry]>,
    incoming: &[VectorClockEntry],
) -> Result<(), VaultError> {
    if let Some(local) = local {
        if manifest::is_rollback(local, incoming) {
            return Err(VaultError::Rollback {
                local_clock: local.to_vec(),
                incoming_clock: incoming.to_vec(),
            });
        }
    }
    Ok(())
}
