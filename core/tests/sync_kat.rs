//! Replay `sync_kat.json` through the public sync API. Pinned vector
//! file — any change to dispatch logic that alters an outcome must be
//! accompanied by a deliberate KAT edit.
//!
//! ## Vector families (schema v2)
//!
//! - `clock_dispatch` — pure vector-clock dispatch. State
//!   (`state_vault_uuid` + `state_highest_vector_clock`) × disk
//!   (`disk_vector_clock`) maps to a `SyncOutcome` variant name.
//!   Replayed NOT here but by the lib unit test
//!   `sync::once::tests::replay_sync_kat_clock_dispatch_vectors`, so the
//!   dispatch it pins can stay private (#75); this file skips the family.
//! - `concurrent_merge_apply_decisions` — full three-step merge flow
//!   (`sync_once → prepare_merge → commit_with_decisions`) on a
//!   per-block-divergent fixture built by a scenario-named fixture
//!   builder (`no_veto`, `single_veto`, `two_veto`). Decisions are
//!   deserialised from JSON and applied verbatim.
//! - `evidence_stale` — drives the commit-time TOCTOU re-check by
//!   mutating the manifest between `prepare_merge` and
//!   `commit_with_decisions`; asserts `SyncError::EvidenceStale`.
//! - `fingerprint_repair` — simulates a partial-commit (block file
//!   rewritten without the manifest update) and asserts that
//!   `open_vault` fires `VaultError::BlockFingerprintMismatch`. The
//!   recovery (idempotent reconvergence via re-running the three-step
//!   flow) is exercised in `sync_merge_crash.rs` proper; the KAT
//!   pins the typed-error surface only.
//! - `conflict_ingestion` — C.1.1a conflict-copy ingestion (#79): a
//!   scenario-named vault with sibling manifest and/or block files is
//!   driven through `sync_once`'s Concurrent arm, and the ingested
//!   `VaultBundle` is checked by count — authenticated manifest copies,
//!   diverging blocks, and the copy envelopes each diverging block holds.
//!
//! The `clock_dispatch` family also has a Python clean-room replay,
//! conformance Section SK (`conformance_lib/sections/sync_pass.py`, #76).
//! The other four families carry scenario names rather than their
//! inputs, so only Rust can replay them; a self-describing schema v3
//! would be needed for a clean-room replay of those.

#![forbid(unsafe_code)]

use secretary_core::sync::{
    commit_with_decisions, compute_manifest_hash, prepare_merge, sync_once, SyncError, SyncOutcome,
    VetoDecision,
};
use secretary_core::vault::block::VectorClockEntry;
use secretary_core::vault::{open_vault, Unlocker, VaultError};
use serde::Deserialize;

mod fixtures;
mod sync_helpers;

use sync_helpers::TEST_MERGING_DEVICE;
mod sync_merge_proptest_helpers;

use sync_merge_proptest_helpers::{
    build_no_veto_fixture, build_same_block_field_lww_no_veto_fixture, build_single_veto_fixture,
    build_two_veto_fixture, drive_sync_once_concurrent, open_identity,
    read_canonical_block_records, COMMIT_NOW_MS, RECORD_A_UUID, RECORD_B_UUID,
};

#[derive(Debug, Deserialize)]
struct Kat {
    schema_version: u32,
    #[allow(dead_code)]
    description: String,
    vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
struct Vector {
    name: String,
    #[serde(flatten)]
    body: VectorBody,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "vector_type")]
enum VectorBody {
    #[serde(rename = "clock_dispatch")]
    // Replayed by the lib unit test in `sync/once/tests.rs` (#75).
    ClockDispatch(serde::de::IgnoredAny),
    #[serde(rename = "concurrent_merge_apply_decisions")]
    ConcurrentMergeApplyDecisions(ConcurrentMergeApplyDecisionsVector),
    #[serde(rename = "evidence_stale")]
    EvidenceStale(EvidenceStaleVector),
    #[serde(rename = "fingerprint_repair")]
    FingerprintRepair(FingerprintRepairVector),
    #[serde(rename = "conflict_ingestion")]
    ConflictIngestion(ConflictIngestionVector),
}

#[derive(Debug, Deserialize)]
struct ConflictIngestionVector {
    scenario: String,
    expected_copies_count: usize,
    expected_diverging_blocks_count: usize,
    /// Copy envelopes (beyond the canonical one) each diverging block holds.
    /// Present exactly when `expected_diverging_blocks_count > 0`, so the
    /// fixture never states a count nothing checks.
    #[serde(default)]
    expected_copy_envelopes_per_diverging_block: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct FingerprintRepairVector {
    scenario: String,
    counter_canonical: u64,
    counter_sibling: u64,
}

#[derive(Debug, Deserialize)]
struct EvidenceStaleVector {
    scenario: String,
    counter_canonical: u64,
    counter_sibling: u64,
    /// New counter written into the racing manifest. The racing
    /// manifest's clock has exactly one entry — `(RACING_DEVICE_UUID,
    /// racing_counter)` — which is well-formed but byte-different from
    /// the prepare-time canonical manifest envelope, forcing the
    /// commit-time freshness re-check to fire `EvidenceStale`.
    racing_counter: u64,
}

#[derive(Debug, Deserialize)]
struct ConcurrentMergeApplyDecisionsVector {
    scenario: String,
    counter_canonical: u64,
    counter_sibling: u64,
    decisions: Vec<DecisionJson>,
    expected_vetoes_count: usize,
    expected_diverging_blocks_count: usize,
    expected_post_commit_outcome: String,
    /// Optional: the number of records the canonical block holds after
    /// commit_with_decisions returns. Distinguishes disjoint-UUID merges
    /// (record count = 2) from same-UUID-LWW merges (count = 1).
    #[serde(default)]
    expected_post_commit_canonical_records_count: Option<usize>,
    /// Optional: the `tombstone` flag of the FIRST record in the
    /// post-commit canonical block. Distinguishes `KeepLocal` (live —
    /// `false`) from `AcceptTombstone` (tombstoned — `true`) at the
    /// KAT level; the deeper field-by-field semantics (death-clock
    /// preserved, last_mod_ms advanced) live in `sync_merge_vetoes.rs`.
    /// Only consulted when
    /// `expected_post_commit_canonical_records_count` is set.
    #[serde(default)]
    expected_canonical_record_tombstoned: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct DecisionJson {
    kind: String,
    record_id: String,
}

const EXPECTED_SCHEMA_VERSION: u32 = 2;
const EXPECTED_VECTOR_COUNT: usize = 19;
const UUID_LEN: usize = 16;

/// Synthetic device UUID for the `evidence_stale` race-window manifest
/// rewrite. Distinct from the fixture's canonical / sibling device
/// UUIDs (which are private to the proptest helpers) so this binary
/// doesn't couple to those constants. Any well-formed new clock advances
/// the on-disk manifest envelope hash off `draft.manifest_hash`.
///
/// Convention for this binary: `[0x99; 16]` is the dedicated "racing
/// writer" identity for `evidence_stale`-style fixtures. Reuse it for
/// any future vector that simulates a third device racing the commit;
/// do not reuse it for non-racing fixture roles (pick a fresh constant
/// instead, so the byte pattern stays a reliable signal of intent).
const RACING_DEVICE_UUID: [u8; UUID_LEN] = [0x99; UUID_LEN];

fn hex_to_uuid(s: &str) -> [u8; UUID_LEN] {
    let bytes = hex::decode(s).expect("hex");
    assert_eq!(bytes.len(), UUID_LEN, "uuid hex must be 16 bytes");
    let mut out = [0u8; UUID_LEN];
    out.copy_from_slice(&bytes);
    out
}

/// Convert a JSON `DecisionJson` into a `VetoDecision`. `record_id` may
/// be a literal 16-byte hex string OR one of the symbolic aliases
/// (`RECORD_A_UUID`, `RECORD_B_UUID`) bound to the proptest-helper
/// fixture constants. Symbolic aliases let scenario vectors reference
/// records by stable name rather than hex copy.
fn decision_from_json(d: &DecisionJson) -> VetoDecision {
    let record_id = match d.record_id.as_str() {
        "RECORD_A_UUID" => RECORD_A_UUID,
        "RECORD_B_UUID" => RECORD_B_UUID,
        hex_id => hex_to_uuid(hex_id),
    };
    match d.kind.as_str() {
        "KeepLocal" => VetoDecision::KeepLocal { record_id },
        "AcceptTombstone" => VetoDecision::AcceptTombstone { record_id },
        other => panic!("unknown VetoDecision kind: {other}"),
    }
}

/// Build a per-block-divergent fixture by scenario name and return the
/// `(folder, _tmp, block_uuid)` triple. The `_tmp` handle MUST stay
/// alive while the folder is in use — dropping it removes the temp
/// directory.
fn build_concurrent_fixture(
    scenario: &str,
    counter_canonical: u64,
    counter_sibling: u64,
) -> (std::path::PathBuf, tempfile::TempDir, [u8; UUID_LEN]) {
    match scenario {
        "no_veto" => build_no_veto_fixture(counter_canonical, counter_sibling),
        "same_block_field_lww_no_veto" => {
            build_same_block_field_lww_no_veto_fixture(counter_canonical, counter_sibling)
        }
        "single_veto" => build_single_veto_fixture(counter_canonical, counter_sibling),
        "two_veto" => build_two_veto_fixture(counter_canonical, counter_sibling),
        other => panic!("unknown scenario name: {other}"),
    }
}

/// Replay a `concurrent_merge_apply_decisions` vector through the full
/// three-step merge flow. The fixture is built from
/// `(scenario, counter_canonical, counter_sibling)`; decisions are
/// deserialised verbatim from JSON; assertions cover the
/// `DraftMerge` shape, `commit_with_decisions` success, and the
/// post-commit `sync_once` outcome.
fn replay_concurrent_merge_apply_decisions(name: &str, v: &ConcurrentMergeApplyDecisionsVector) {
    let (folder, _tmp, block_uuid) =
        build_concurrent_fixture(&v.scenario, v.counter_canonical, v.counter_sibling);
    let identity = open_identity(&folder);
    let (bundle, plan) = drive_sync_once_concurrent(&folder);

    let draft = prepare_merge(&folder, &identity, &bundle, &plan, TEST_MERGING_DEVICE)
        .unwrap_or_else(|e| panic!("vector {name} prepare_merge failed: {e}"));
    assert_eq!(
        draft.vetoes.len(),
        v.expected_vetoes_count,
        "vector {name} vetoes count mismatch",
    );
    assert_eq!(
        draft.plan.diverging_blocks.len(),
        v.expected_diverging_blocks_count,
        "vector {name} diverging_blocks count mismatch",
    );

    let decisions: Vec<VetoDecision> = v.decisions.iter().map(decision_from_json).collect();
    let _password = fixtures::golden_vault_001_password();
    let new_state = commit_with_decisions(&folder, &identity, draft, decisions, COMMIT_NOW_MS)
        .unwrap_or_else(|e| panic!("vector {name} commit_with_decisions failed: {e}"));

    if let Some(expected_count) = v.expected_post_commit_canonical_records_count {
        let records = read_canonical_block_records(&folder, block_uuid);
        assert_eq!(
            records.len(),
            expected_count,
            "vector {name} canonical-block records count mismatch",
        );
        if let Some(expected_tombstoned) = v.expected_canonical_record_tombstoned {
            // `read_canonical_block_records` does not promise a stable
            // record ordering — `records[0]` is only an unambiguous
            // target when the canonical block holds exactly one record.
            // Fail loudly if a future vector pairs this field with a
            // multi-record post-commit state; that case needs a
            // per-record-uuid-keyed assertion shape, not `records[0]`.
            assert_eq!(
                records.len(),
                1,
                "vector {name} expected_canonical_record_tombstoned is only meaningful \
                 when the post-commit canonical block holds exactly 1 record (got {})",
                records.len(),
            );
            assert_eq!(
                records[0].tombstone, expected_tombstoned,
                "vector {name} canonical-block first record tombstone-flag mismatch",
            );
        }
    }

    // Closure property: re-running `sync_once` against the post-commit
    // state on the now-updated disk returns the expected terminal
    // outcome. For all current vectors this is `NothingToDo` (the
    // commit folded both manifests' clocks into the canonical, so
    // `clock_relation` sees `Equal`).
    let outcome2 = sync_once(&folder, &identity, &new_state, 0u64)
        .unwrap_or_else(|e| panic!("vector {name} post-commit sync_once failed: {e}"));
    match (v.expected_post_commit_outcome.as_str(), &outcome2) {
        ("NothingToDo", SyncOutcome::NothingToDo) => {}
        (expected, actual) => {
            panic!("vector {name} expected post-commit {expected} got {actual:?}",)
        }
    }
}

/// Replay an `evidence_stale` vector. Drives the commit-time TOCTOU
/// freshness re-check (`commit_with_decisions` step 2): after
/// `prepare_merge` captures the manifest hash, the canonical manifest
/// is rewritten with a fresh well-formed clock. The subsequent commit
/// must abort with `SyncError::EvidenceStale` and leave the manifest
/// bytes unchanged (zero disk writes from the commit).
fn replay_evidence_stale(name: &str, v: &EvidenceStaleVector) {
    let (folder, _tmp, _block_uuid) =
        build_concurrent_fixture(&v.scenario, v.counter_canonical, v.counter_sibling);
    let identity = open_identity(&folder);
    let (bundle, plan) = drive_sync_once_concurrent(&folder);

    let draft = prepare_merge(&folder, &identity, &bundle, &plan, TEST_MERGING_DEVICE)
        .unwrap_or_else(|e| panic!("vector {name} prepare_merge failed: {e}"));

    let racing_clock = vec![VectorClockEntry {
        device_uuid: RACING_DEVICE_UUID,
        counter: v.racing_counter,
    }];
    sync_helpers::write_manifest_at(
        &folder,
        sync_helpers::MANIFEST_FILENAME,
        racing_clock,
        &sync_helpers::SIBLING_NONCE_C,
    );

    let manifest_path = folder.join(sync_helpers::MANIFEST_FILENAME);
    let bytes_before = std::fs::read(&manifest_path)
        .unwrap_or_else(|e| panic!("vector {name} read manifest pre-commit failed: {e}"));
    let hash_before = compute_manifest_hash(&bytes_before);

    let _password = fixtures::golden_vault_001_password();
    let err =
        commit_with_decisions(&folder, &identity, draft, Vec::new(), COMMIT_NOW_MS).unwrap_err();
    assert!(
        matches!(err, SyncError::EvidenceStale),
        "vector {name} expected SyncError::EvidenceStale, got {err:?}",
    );

    let bytes_after = std::fs::read(&manifest_path)
        .unwrap_or_else(|e| panic!("vector {name} read manifest post-commit failed: {e}"));
    let hash_after = compute_manifest_hash(&bytes_after);
    assert_eq!(
        hash_before, hash_after,
        "vector {name} EvidenceStale must abort with NO disk writes",
    );
}

/// Replay a `fingerprint_repair` vector. Simulates a partial-commit
/// post-condition (block file rewritten without the manifest update)
/// by flipping a byte in the canonical block file, then asserts
/// `open_vault` fires `VaultError::BlockFingerprintMismatch` at open
/// time. The full crash-recovery flow (idempotent reconvergence via
/// re-running the three-step API) is exercised by
/// `sync_merge_crash.rs::partial_commit_recovers_via_idempotent_re_run`;
/// this KAT pins the typed-error surface only.
fn replay_fingerprint_repair(name: &str, v: &FingerprintRepairVector) {
    let (folder, _tmp, block_uuid) =
        build_concurrent_fixture(&v.scenario, v.counter_canonical, v.counter_sibling);

    // Corrupt the canonical block file by flipping a single byte. The
    // manifest still references the OLD block fingerprint; the on-disk
    // bytes hash to a different value; `open_vault`'s eager
    // `verify_block_fingerprints` step (Task 5) detects the mismatch.
    let block_path = sync_helpers::block_file_path(&folder, &block_uuid);
    let mut bytes = std::fs::read(&block_path)
        .unwrap_or_else(|e| panic!("vector {name} read block failed: {e}"));
    assert!(
        !bytes.is_empty(),
        "vector {name} block file empty; cannot corrupt",
    );
    bytes[0] ^= 0xFF;
    std::fs::write(&block_path, &bytes)
        .unwrap_or_else(|e| panic!("vector {name} write corrupted block failed: {e}"));

    let password = fixtures::golden_vault_001_password();
    let err = open_vault(&folder, Unlocker::Password(&password), None).unwrap_err();
    assert!(
        matches!(err, VaultError::BlockFingerprintMismatch { .. }),
        "vector {name} expected VaultError::BlockFingerprintMismatch, got {err:?}",
    );
}

/// Sibling manifest filename shared by the two manifest-only ingestion
/// scenarios (Syncthing-style naming).
const INGESTION_SIBLING_MANIFEST: &str = "manifest.cbor.enc.sync-conflict-from-device-bb";

/// Third writer of the `block_two_siblings` scenario. Distinct from the
/// proptest helpers' canonical (`0x0A`), sibling (`0x0B`) and local
/// (`0x0C`) devices, so all three block clocks stay pairwise concurrent.
const THIRD_DEVICE_UUID: [u8; UUID_LEN] = [0x0D; UUID_LEN];

fn single_entry_clock(device_uuid: [u8; UUID_LEN], counter: u64) -> Vec<VectorClockEntry> {
    vec![VectorClockEntry {
        device_uuid,
        counter,
    }]
}

/// Build a `conflict_ingestion` vault by scenario name. The `_tmp` handle
/// MUST stay alive while the folder is in use.
fn build_ingestion_fixture(scenario: &str) -> (std::path::PathBuf, tempfile::TempDir) {
    match scenario {
        "one_sibling_manifest" | "one_sibling_manifest_sig_tampered" => {
            let (folder, tmp) = sync_helpers::fresh_vault_two_concurrent_manifests(
                single_entry_clock([0xAA; UUID_LEN], 5),
                INGESTION_SIBLING_MANIFEST,
                single_entry_clock([0xBB; UUID_LEN], 3),
            );
            if scenario == "one_sibling_manifest_sig_tampered" {
                // The last byte sits inside the trailing ML-DSA-65
                // signature (§4.1 envelope), so only the signature breaks.
                let path = folder.join(INGESTION_SIBLING_MANIFEST);
                let mut bytes = std::fs::read(&path).expect("read sibling manifest");
                let last = bytes.len() - 1;
                bytes[last] ^= 0x01;
                std::fs::write(&path, &bytes).expect("write tampered sibling manifest");
            }
            (folder, tmp)
        }
        "block_two_siblings" => {
            // Canonical + one sibling copy of the first block, then a second
            // sibling copy from a third device: three concurrent copies.
            let (folder, tmp, block_uuid) = build_no_veto_fixture(5, 3);
            sync_helpers::add_concurrent_block_sibling(
                &folder,
                block_uuid,
                sync_helpers::BlockCopy {
                    records: vec![sync_helpers::live_record(
                        [0xDD; UUID_LEN],
                        THIRD_DEVICE_UUID,
                        300,
                        "third",
                    )],
                    block_clock: single_entry_clock(THIRD_DEVICE_UUID, 1),
                    manifest_clock: single_entry_clock(THIRD_DEVICE_UUID, 4),
                },
                sync_helpers::SiblingFiles {
                    manifest_filename: "manifest.cbor.enc.sync-conflict-from-device-dd",
                    block_suffix: ".sync-conflict-from-device-dd",
                },
                COMMIT_NOW_MS,
            );
            (folder, tmp)
        }
        other => panic!("unknown conflict_ingestion scenario: {other}"),
    }
}

/// Replay a `conflict_ingestion` vector: drive `sync_once` down its
/// Concurrent arm and check what the ingested `VaultBundle` holds.
fn replay_conflict_ingestion(name: &str, v: &ConflictIngestionVector) {
    let (folder, _tmp) = build_ingestion_fixture(&v.scenario);
    let (bundle, _plan) = drive_sync_once_concurrent(&folder);
    assert_eq!(
        bundle.copies.len(),
        v.expected_copies_count,
        "vector {name} authenticated manifest copies count mismatch",
    );
    assert_eq!(
        bundle.diverging_blocks.len(),
        v.expected_diverging_blocks_count,
        "vector {name} diverging_blocks count mismatch",
    );
    assert_eq!(
        v.expected_copy_envelopes_per_diverging_block.is_some(),
        v.expected_diverging_blocks_count > 0,
        "vector {name}: expected_copy_envelopes_per_diverging_block must be set \
         exactly when a block is expected to diverge",
    );
    for (uuid, divergence) in &bundle.diverging_blocks {
        assert_eq!(
            Some(divergence.copy_envelopes.len()),
            v.expected_copy_envelopes_per_diverging_block,
            "vector {name} copy_envelopes count mismatch for block {}",
            hex::encode(uuid),
        );
    }
}

#[test]
fn replay_sync_kat() {
    let raw = std::fs::read_to_string("tests/data/sync_kat.json").unwrap();
    let kat: Kat = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        kat.schema_version, EXPECTED_SCHEMA_VERSION,
        "sync_kat.json schema_version drift"
    );

    for v in &kat.vectors {
        match &v.body {
            VectorBody::ClockDispatch(_) => {}
            VectorBody::ConcurrentMergeApplyDecisions(body) => {
                replay_concurrent_merge_apply_decisions(&v.name, body)
            }
            VectorBody::EvidenceStale(body) => replay_evidence_stale(&v.name, body),
            VectorBody::FingerprintRepair(body) => replay_fingerprint_repair(&v.name, body),
            VectorBody::ConflictIngestion(body) => replay_conflict_ingestion(&v.name, body),
        }
    }

    assert_eq!(
        kat.vectors.len(),
        EXPECTED_VECTOR_COUNT,
        "sync_kat.json vector count drift"
    );
}
