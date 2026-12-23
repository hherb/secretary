//! Integration tests for C.1.1a conflict-copy ingestion: siblings that
//! must NOT authenticate, plus the block-divergence path end to end (#78).
//!
//! Each manifest forgery below is signed by the REAL owner and breaks
//! exactly one of the authenticator's MUST rules (see
//! `sync_helpers::ManifestForgery`), so each test fails if its rule is
//! deleted. A sibling from a whole second vault would fail rules 2-5 at
//! once and pin none of them.

#![forbid(unsafe_code)]

mod fixtures;
mod sync_helpers;

use rand::RngCore;
use secretary_core::sync::{sync_once, SyncOutcome, SyncState, VaultBundle};
use secretary_core::unlock::open_with_password;
use secretary_core::vault::block::VectorClockEntry;
use sync_helpers::{
    block_file_path, fresh_vault_two_concurrent_blocks, fresh_vault_with_clock,
    golden_vault_001_first_block_uuid, live_record, write_forged_manifest_at, BlockCopy,
    ManifestForgery, SiblingFiles, SIBLING_NONCE_B,
};

use fixtures::extract_vault_uuid;

const SIBLING_MANIFEST_FILENAME: &str = "manifest.cbor.enc.sync-conflict-from-device-bb";
const SIBLING_BLOCK_SUFFIX: &str = ".sync-conflict-from-device-bb";
const CANONICAL_DEVICE: [u8; 16] = [0x0A; 16];
const SIBLING_DEVICE: [u8; 16] = [0x0B; 16];
const LOCAL_DEVICE: [u8; 16] = [0x0C; 16];

fn clock(device: [u8; 16]) -> Vec<VectorClockEntry> {
    vec![VectorClockEntry {
        device_uuid: device,
        counter: 1,
    }]
}

fn random_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b
}

/// `sync_once` on the Concurrent arm (the local seen-clock names a device
/// neither manifest does), returning the bundle it ingested.
fn concurrent_bundle(folder: &std::path::Path) -> VaultBundle {
    let password = fixtures::golden_vault_001_password();
    let vault_toml = std::fs::read(folder.join("vault.toml")).expect("read vault.toml");
    let bundle = std::fs::read(folder.join("identity.bundle.enc")).expect("read bundle");
    let identity = open_with_password(&vault_toml, &bundle, &password).expect("unlock");
    let state =
        SyncState::new(extract_vault_uuid(folder), clock(LOCAL_DEVICE)).expect("SyncState::new");
    match sync_once(folder, &identity, &state, 0).expect("sync_once") {
        SyncOutcome::ConcurrentDetected { bundle, .. } => bundle,
        other => panic!("expected ConcurrentDetected, got {other:?}"),
    }
}

/// A canonical vault plus one owner-signed sibling manifest carrying `forgery`.
fn vault_with_forged_sibling(forgery: ManifestForgery) -> (std::path::PathBuf, tempfile::TempDir) {
    let (folder, tmp) = fresh_vault_with_clock(clock(CANONICAL_DEVICE));
    write_forged_manifest_at(
        &folder,
        SIBLING_MANIFEST_FILENAME,
        clock(SIBLING_DEVICE),
        &SIBLING_NONCE_B,
        forgery,
    );
    (folder, tmp)
}

/// MUST rule 3: a sibling bound to another vault is dropped, even though it
/// is owner-signed, AEAD-valid and internally consistent.
#[test]
fn sibling_with_foreign_vault_uuid_is_silently_rejected() {
    let (folder, _tmp) = vault_with_forged_sibling(ManifestForgery::VaultUuid(random_16()));
    assert!(folder.join(SIBLING_MANIFEST_FILENAME).exists());
    let bundle = concurrent_bundle(&folder);
    assert!(
        bundle.copies.is_empty(),
        "a sibling naming another vault_uuid must not authenticate"
    );
}

/// MUST rule 4: a sibling claiming another author is dropped, even though
/// the owner's signature over it verifies (`author_fingerprint` is outside
/// the signed range).
#[test]
fn sibling_with_foreign_author_fingerprint_is_silently_rejected() {
    let (folder, _tmp) = vault_with_forged_sibling(ManifestForgery::AuthorFingerprint(random_16()));
    assert!(folder.join(SIBLING_MANIFEST_FILENAME).exists());
    let bundle = concurrent_bundle(&folder);
    assert!(
        bundle.copies.is_empty(),
        "a sibling naming another author_fingerprint must not authenticate"
    );
}

/// A canonical and a sibling copy of the golden vault's first block, with
/// concurrent block and manifest clocks. Returns the block uuid too.
fn vault_with_block_sibling() -> (std::path::PathBuf, tempfile::TempDir, [u8; 16]) {
    let (probe, _probe_tmp) = fresh_vault_with_clock(Vec::new());
    let block_uuid = golden_vault_001_first_block_uuid(&probe);
    let (folder, tmp) = fresh_vault_two_concurrent_blocks(
        block_uuid,
        BlockCopy {
            records: vec![live_record([0xAA; 16], CANONICAL_DEVICE, 100, "canonical")],
            block_clock: clock(CANONICAL_DEVICE),
            manifest_clock: clock(CANONICAL_DEVICE),
        },
        BlockCopy {
            records: vec![live_record([0xBB; 16], SIBLING_DEVICE, 200, "sibling")],
            block_clock: clock(SIBLING_DEVICE),
            manifest_clock: clock(SIBLING_DEVICE),
        },
        SiblingFiles {
            manifest_filename: SIBLING_MANIFEST_FILENAME,
            block_suffix: SIBLING_BLOCK_SUFFIX,
        },
        1_000_000,
    );
    (folder, tmp, block_uuid)
}

fn sibling_block_path(folder: &std::path::Path, block_uuid: &[u8; 16]) -> std::path::PathBuf {
    let mut p = block_file_path(folder, block_uuid).into_os_string();
    p.push(SIBLING_BLOCK_SUFFIX);
    p.into()
}

/// Block divergence end to end: the authenticated sibling block lands in
/// `bundle.diverging_blocks[uuid].copy_envelopes`.
#[test]
fn diverging_block_sibling_is_ingested_end_to_end() {
    let (folder, _tmp, block_uuid) = vault_with_block_sibling();
    let bundle = concurrent_bundle(&folder);
    assert_eq!(bundle.copies.len(), 1, "the sibling manifest authenticates");
    let divergence = bundle
        .diverging_blocks
        .get(&block_uuid)
        .expect("the block diverges");
    assert_eq!(
        divergence.canonical_envelope.source_path,
        block_file_path(&folder, &block_uuid)
    );
    let copy_paths: Vec<_> = divergence
        .copy_envelopes
        .iter()
        .map(|e| e.source_path.clone())
        .collect();
    assert_eq!(copy_paths, vec![sibling_block_path(&folder, &block_uuid)]);
}

/// A tampered sibling block fails the block authenticator and is dropped;
/// the block is still reported as diverging (by its manifests).
#[test]
fn tampered_diverging_block_sibling_is_silently_rejected() {
    let (folder, _tmp, block_uuid) = vault_with_block_sibling();
    let path = sibling_block_path(&folder, &block_uuid);
    let mut bytes = std::fs::read(&path).expect("read sibling block");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01; // inside the trailing ML-DSA-65 signature
    std::fs::write(&path, &bytes).expect("write tampered block");

    let bundle = concurrent_bundle(&folder);
    let divergence = bundle
        .diverging_blocks
        .get(&block_uuid)
        .expect("the block still diverges by its manifests");
    assert!(
        divergence.copy_envelopes.is_empty(),
        "a sibling block whose signature fails must not authenticate"
    );
}
