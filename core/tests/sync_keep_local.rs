//! A `KeepLocal` decision has to outlast the tombstone it rejects (#1008).
//!
//! The decision is a resurrection in crypto-design §11.3's sense: a live
//! write strictly after the death clock, its fields re-clocked past the
//! staleness filter. A record written back as it was would lose to the same
//! tombstone at the next merge that meets it.

mod convergence_helpers;
mod fixtures;
mod sync_helpers;

use convergence_helpers::{
    baseline_from_seeded, bundle_as, reconcile, sync_as_merger, Baseline, Device, VetoPolicy,
};
use secretary_core::sync::{
    commit_with_decisions, prepare_merge, sync_once, SyncOutcome, SyncState, VetoDecision,
};
use secretary_core::unlock::open_with_password;
use secretary_core::vault::block::VectorClockEntry;
use secretary_core::vault::{open_vault, Record, RecordFieldValue, Unlocker};

const KEEPER: [u8; 16] = [0x0A; 16];
const DELETER: [u8; 16] = [0x0B; 16];
const BLOCK: [u8; 16] = [0xBB; 16];
const KEPT_RECORD: [u8; 16] = [0xAA; 16];
const OTHER_RECORD: [u8; 16] = [0xAC; 16];

const EDIT_MS: u64 = 100;
const DELETE_MS: u64 = 200;
const SECOND_EDIT_MS: u64 = 300;
const SECOND_MERGE_MS: u64 = 400;

fn record(records: &[Record], uuid: [u8; 16]) -> &Record {
    records
        .iter()
        .find(|r| r.record_uuid == uuid)
        .expect("record in the block")
}

fn text(record: &Record, field: &str) -> String {
    match &record.fields.get(field).expect("field present").value {
        RecordFieldValue::Text(s) => s.expose().to_string(),
        other => panic!("expected Text, got {other:?}"),
    }
}

/// The keeping device merges and keeps the record. Before it sees that merge,
/// the deleting device edits another record of the same block, so its copy
/// (which holds the tombstone) is concurrent with the kept one. The keep
/// survives the merge of the two, whichever device runs it, with no second
/// prompt. The keeper's clock reads after, at and behind the deletion.
#[test]
fn a_kept_record_survives_a_later_merge_with_the_deleting_devices_edit() {
    for keep_ms in [DELETE_MS + 50, DELETE_MS, DELETE_MS - 50] {
        let baseline = {
            let fresh = Baseline::create();
            let mut seed = Device::fork(&fresh, [0x00; 16], 0x55);
            seed.edit_text_field(BLOCK, KEPT_RECORD, "k", "seed", 10);
            baseline_from_seeded(fresh, &seed)
        };
        let mut keeper = Device::fork(&baseline, KEEPER, 0xA0);
        let mut deleter = Device::fork(&baseline, DELETER, 0xB0);
        keeper.edit_text_field(BLOCK, KEPT_RECORD, "k", "kept", EDIT_MS);
        deleter.tombstone(BLOCK, KEPT_RECORD, DELETE_MS);

        let shared = reconcile(&keeper, Some(&deleter), BLOCK);
        let (identity, bundle, plan) = bundle_as(&baseline, shared.folder(), &deleter, keep_ms);
        let draft = prepare_merge(shared.folder(), &identity, &bundle, &plan, KEEPER)
            .expect("prepare_merge");
        assert_eq!(draft.vetoes.len(), 1, "the deletion is offered as a veto");
        let keep = VetoDecision::KeepLocal {
            record_id: KEPT_RECORD,
        };
        commit_with_decisions(shared.folder(), &identity, draft, vec![keep], keep_ms)
            .expect("commit_with_decisions");
        // The keeper's vault after the merge, as a device to reconcile from.
        let merged = Baseline::from_folder(shared.folder(), baseline.password().clone());
        let kept = Device::fork(&merged, KEEPER, 0xA1);

        deleter.add_text_record(BLOCK, OTHER_RECORD, "k", "other", SECOND_EDIT_MS);

        for (canonical, merger, label) in [
            (&deleter, &kept, "the keeper merges"),
            (&kept, &deleter, "the deleter merges"),
        ] {
            let label = format!("{label}, keep_ms = {keep_ms}");
            let shared = reconcile(canonical, Some(merger), BLOCK);
            sync_as_merger(
                &baseline,
                shared.folder(),
                merger,
                VetoPolicy::NoVetoExpected,
                SECOND_MERGE_MS,
            );
            let records = convergence_helpers::decrypt_block_records(
                shared.folder(),
                baseline.password(),
                BLOCK,
            );
            let kept_record = record(&records, KEPT_RECORD);
            assert!(!kept_record.tombstone, "{label}: the keep was undone");
            assert_eq!(text(kept_record, "k"), "kept", "{label}");
            assert_eq!(text(record(&records, OTHER_RECORD), "k"), "other");
        }
    }
}

const SECOND_SIBLING: [u8; 16] = [0x0E; 16];
const MERGING_DEVICE: [u8; 16] = [0x0D; 16];
const LOCAL_SEEN_DEVICE: [u8; 16] = [0x0C; 16];

fn vc(device_uuid: [u8; 16]) -> VectorClockEntry {
    VectorClockEntry {
        device_uuid,
        counter: 1,
    }
}

/// Three copies: the canonical one holds the record live, a sibling deleted
/// it later, and a second sibling, which had seen both, holds it live again
/// with a newer edit. The merge adopts that last copy, so the tombstone
/// has already lost. The veto still fires (#763), and `KeepLocal` must not
/// answer it by writing the old canonical copy over the newer edit.
#[test]
fn keep_local_does_not_overwrite_a_newer_live_edit_the_merge_adopted() {
    let (probe, _probe_tmp) = sync_helpers::fresh_vault_with_clock(Vec::new());
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&probe);
    let mut deleted = sync_helpers::live_record(KEPT_RECORD, DELETER, DELETE_MS, "gone");
    deleted.tombstone = true;
    deleted.tombstoned_at_ms = DELETE_MS;
    let mut newer = sync_helpers::live_record(KEPT_RECORD, SECOND_SIBLING, SECOND_EDIT_MS, "newer");
    newer.tombstoned_at_ms = DELETE_MS;
    let adopted_clock = vec![vc(KEEPER), vc(DELETER), vc(SECOND_SIBLING)];

    let (folder, _tmp) = sync_helpers::fresh_vault_two_concurrent_blocks(
        block_uuid,
        sync_helpers::BlockCopy {
            records: vec![sync_helpers::live_record(
                KEPT_RECORD,
                KEEPER,
                EDIT_MS,
                "old",
            )],
            block_clock: vec![vc(KEEPER)],
            manifest_clock: vec![vc(KEEPER)],
        },
        sync_helpers::BlockCopy {
            records: vec![deleted],
            block_clock: vec![vc(DELETER)],
            manifest_clock: vec![vc(DELETER)],
        },
        sync_helpers::SiblingFiles {
            manifest_filename: "manifest.cbor.enc.sync-conflict-from-device-bb",
            block_suffix: ".sync-conflict-from-device-bb",
        },
        SECOND_EDIT_MS,
    );
    sync_helpers::add_concurrent_block_sibling(
        &folder,
        block_uuid,
        sync_helpers::BlockCopy {
            records: vec![newer.clone()],
            block_clock: adopted_clock.clone(),
            manifest_clock: vec![vc(SECOND_SIBLING)],
        },
        sync_helpers::SiblingFiles {
            manifest_filename: "manifest.cbor.enc.sync-conflict-from-device-ee",
            block_suffix: ".sync-conflict-from-device-ee",
        },
        SECOND_EDIT_MS,
    );

    let password = fixtures::golden_vault_001_password();
    let identity = open_with_password(
        &std::fs::read(folder.join("vault.toml")).expect("vault.toml"),
        &std::fs::read(folder.join("identity.bundle.enc")).expect("bundle"),
        &password,
    )
    .expect("open_with_password");
    let state = SyncState::new(
        fixtures::extract_vault_uuid(&folder),
        vec![vc(LOCAL_SEEN_DEVICE)],
    )
    .expect("SyncState::new");
    let SyncOutcome::ConcurrentDetected { bundle, plan, .. } =
        sync_once(&folder, &identity, &state, 0).expect("sync_once")
    else {
        panic!("expected ConcurrentDetected");
    };
    let draft =
        prepare_merge(&folder, &identity, &bundle, &plan, MERGING_DEVICE).expect("prepare_merge");
    assert_eq!(draft.vetoes.len(), 1, "fixture: the older tombstone vetoes");
    let keep = VetoDecision::KeepLocal {
        record_id: KEPT_RECORD,
    };
    commit_with_decisions(&folder, &identity, draft, vec![keep], SECOND_MERGE_MS)
        .expect("commit_with_decisions");

    let open = open_vault(&folder, Unlocker::Password(&password), None).expect("open_vault");
    let entry = open
        .manifest
        .blocks
        .iter()
        .find(|b| b.block_uuid == block_uuid)
        .expect("block entry");
    // An adopted copy written unchanged keeps its clock (§11.2): a tick here
    // would only make the block concurrent with that copy again.
    assert_eq!(entry.vector_clock_summary, adopted_clock);
    let bytes =
        std::fs::read(sync_helpers::block_file_path(&folder, &block_uuid)).expect("read block");
    let records = sync_helpers::decrypt_block_using_open(&open, &bytes)
        .expect("decrypt block")
        .records;
    assert_eq!(records, vec![newer], "the adopted edit stands untouched");
}
