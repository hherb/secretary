//! Manifest conflict copies: the 1a-D4 authentication rules, the sibling
//! scan, and their composition (moved verbatim from `ingest.rs`, #784).

use std::path::{Path, PathBuf};

use crate::crypto::aead::{AeadKey, AEAD_TAG_LEN};
use crate::crypto::sig::{Ed25519Public, MlDsa65Public};
use crate::identity::fingerprint::Fingerprint;
use crate::sync::bundle::ManifestSnapshot;
use crate::vault::orchestrators::MANIFEST_FILENAME;
use crate::vault::{decode_manifest_file, decrypt_manifest_body, verify_manifest};

/// Attempt to decode + authenticate one candidate manifest envelope
/// against the canonical owner identity. Returns `Some(snapshot)` if
/// ALL FIVE 1a-D4 MUST rules hold; returns `None` otherwise (callers
/// silently ignore, per spec).
///
/// The five MUSTs:
///   1. Bytes decode as a `ManifestFile` envelope (CBOR + magic).
///   2. §8 hybrid signature (Ed25519 ∧ ML-DSA-65) verifies under the
///      canonical owner's public keys.
///   3. The envelope's signed header carries the same `vault_uuid` as
///      the canonical manifest.
///   4. The envelope's `author_fingerprint` matches the canonical
///      owner's contact-card fingerprint.
///   5. AEAD-decrypts with the unlocked Identity Block Key.
///
/// Plus one defensive §4.3 cross-check (body's `vault_uuid` matches
/// the signed header's) carried forward from `read_and_verify_manifest`.
///
/// On any failure, returns `None` and emits a `tracing::debug!` line
/// for forensic diagnostics. "Silent ignore" is only safe because all
/// five MUSTs hold; weakening any of them would open a CRDT-merge
/// poisoning path (spec §1a-D4).
///
/// Pure function — performs no I/O, no environment access.
#[must_use]
pub(crate) fn authenticate_manifest_envelope(
    candidate_bytes: &[u8],
    candidate_source_path: PathBuf,
    expected_vault_uuid: [u8; 16],
    expected_author_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
    ibk: &AeadKey,
) -> Option<ManifestSnapshot> {
    // Rule 1: decode envelope.
    let envelope = match decode_manifest_file(candidate_bytes) {
        Ok(env) => env,
        Err(err) => {
            tracing::debug!(
                path = %candidate_source_path.display(),
                error = %err,
                "conflict-copy rejected: manifest decode failed"
            );
            return None;
        }
    };

    // Rule 3: vault_uuid in signed header must match canonical.
    if envelope.header.vault_uuid != expected_vault_uuid {
        tracing::debug!(
            path = %candidate_source_path.display(),
            "conflict-copy rejected: vault_uuid mismatch"
        );
        return None;
    }

    // Rule 4: author_fingerprint must match canonical's owner.
    if envelope.author_fingerprint != expected_author_fp {
        tracing::debug!(
            path = %candidate_source_path.display(),
            "conflict-copy rejected: author_fingerprint mismatch"
        );
        return None;
    }

    // Rule 2: hybrid Ed25519 ∧ ML-DSA-65 signature must verify under
    // the canonical owner's keys. The verify call returns Err on EITHER
    // half failing — there is no OR-short-circuit; both halves must
    // hold (CLAUDE.md / docs/crypto-design.md §8).
    if let Err(err) = verify_manifest(&envelope, owner_ed25519_pk, owner_ml_dsa_65_pk) {
        tracing::debug!(
            path = %candidate_source_path.display(),
            error = %err,
            "conflict-copy rejected: hybrid signature verification failed"
        );
        return None;
    }

    // Rule 5: AEAD-decrypt the body with the unlocked Identity Block
    // Key. The IBK is authenticated by the unlock flow that produced
    // it; success here proves the conflict-copy was written by an
    // identity that knew the IBK and that the body bytes haven't been
    // tampered post-write.
    let mut ct_with_tag = Vec::with_capacity(envelope.aead_ct.len() + AEAD_TAG_LEN);
    ct_with_tag.extend_from_slice(&envelope.aead_ct);
    ct_with_tag.extend_from_slice(&envelope.aead_tag);
    let body =
        match decrypt_manifest_body(&envelope.header, &ct_with_tag, ibk, &envelope.aead_nonce) {
            Ok(b) => b,
            Err(err) => {
                // NOT only AEAD: `decrypt_manifest_body` calls
                // `decode_manifest`, so as of #572/#573 this arm also fires
                // for `NonCanonicalEncoding`, `DuplicateKey`,
                // `VectorClockDuplicateDevice`, `WrongType` and
                // `MissingField` — a peer whose encoder emits an array out
                // of its §4.2 sort order lands here, not on a key problem.
                // The message named AEAD alone until the #584 review, which
                // would send an operator after key/nonce corruption for an
                // encoder bug. The specific cause is in `error`.
                tracing::debug!(
                    path = %candidate_source_path.display(),
                    error = %err,
                    "conflict-copy rejected: manifest body decrypt or decode failed"
                );
                return None;
            }
        };

    // Defensive §4.3 cross-check: body's vault_uuid matches the signed
    // header's. The AAD bind would already catch a header tamper, but
    // the body-level field is independent and worth a final eq.
    if body.vault_uuid != envelope.header.vault_uuid {
        tracing::debug!(
            path = %candidate_source_path.display(),
            "conflict-copy rejected: body.vault_uuid != header.vault_uuid"
        );
        return None;
    }

    Some(ManifestSnapshot {
        manifest: body,
        raw_envelope_bytes: candidate_bytes.to_vec(),
        source_path: candidate_source_path,
    })
}

/// Enumerate files in `folder` that are candidate manifest
/// conflict-copies — i.e. files whose name STARTS with the canonical
/// manifest filename (`manifest.cbor.enc`) and is not identical to
/// it. Returns sorted by path for deterministic test output.
///
/// I/O failure (folder missing, permission denied) returns the
/// wrapped `std::io::Error`. Per-entry failures (e.g. transient
/// read-dir hiccups on a symlink loop) are silently skipped so one
/// poison entry can't deny-of-service the whole scan.
///
/// The `starts_with(MANIFEST_FILENAME)` filter covers all observed
/// cloud-sync naming conventions: Dropbox
/// `manifest.cbor.enc (conflicted copy …)`, iCloud
/// `manifest.cbor.enc 2`, Syncthing
/// `manifest.cbor.enc.sync-conflict-…`, etc. The filter is the
/// heuristic discovery hook — authentication is the security
/// boundary (spec §1a-D3).
pub(crate) fn enumerate_manifest_siblings(folder: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut out: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if name == MANIFEST_FILENAME {
            continue;
        }
        if !name.starts_with(MANIFEST_FILENAME) {
            continue;
        }
        out.push(path);
    }
    out.sort();
    Ok(out)
}

/// DoS bound for one candidate manifest envelope. Real-world
/// manifests on `golden_vault_001` are KB-scale; this 1 MiB ceiling
/// is ~1000× slack. Any file above this limit is silently skipped at
/// the scan layer — a malicious cloud-folder host can't pivot a
/// gigabyte file into the decoder.
const MAX_MANIFEST_SIZE: usize = 1024 * 1024;

/// Compose [`enumerate_manifest_siblings`] +
/// [`authenticate_manifest_envelope`]: scan the vault folder for
/// sibling manifest files and return only those that authenticate.
///
/// Read I/O on individual sibling files is downgraded to a debug log
/// rather than a hard error so one un-readable entry can't fail the
/// whole scan. The initial `read_dir` failure IS propagated — a
/// missing folder is a programmer/integration error, not a runtime
/// silent-reject case.
///
/// Per-file authentication failures are silently dropped (spec
/// §1a-D3). The "silently ignore" disposition is only safe because
/// `authenticate_manifest_envelope` enforces all five §1a-D4 MUSTs.
pub(crate) fn ingest_manifest_copies(
    folder: &Path,
    canonical_vault_uuid: [u8; 16],
    canonical_owner_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
    ibk: &AeadKey,
) -> Result<Vec<ManifestSnapshot>, std::io::Error> {
    let sibling_paths = enumerate_manifest_siblings(folder)?;
    let mut copies: Vec<ManifestSnapshot> = Vec::with_capacity(sibling_paths.len());

    for path in sibling_paths {
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(err) => {
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "conflict-copy skipped: read error"
                );
                continue;
            }
        };
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_SIZE {
            tracing::debug!(
                path = %path.display(),
                size = bytes.len(),
                "conflict-copy skipped: size out of bounds"
            );
            continue;
        }
        if let Some(snapshot) = authenticate_manifest_envelope(
            &bytes,
            path.clone(),
            canonical_vault_uuid,
            canonical_owner_fp,
            owner_ed25519_pk,
            owner_ml_dsa_65_pk,
            ibk,
        ) {
            copies.push(snapshot);
        }
    }
    Ok(copies)
}
