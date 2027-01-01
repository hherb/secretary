//! A `KeepLocal` decision has to outlast the tombstone it rejects (#1008), and
//! an edit that beats a deletion without asking has to keep its whole record
//! (#1028).
//!
//! A keep decision is a resurrection in crypto-design §11.3's sense: a live
//! write strictly after the death clock, its fields re-clocked past the
//! staleness filter. A record written back as it was would lose to the same
//! tombstone at the next merge that meets it.

mod convergence_helpers;
mod fixtures;
mod sync_helpers;

use convergence_helpers::{
    assert_converged, baseline_from_seeded, bundle_as, decrypt_state, reconcile, sync_as_merger,
    Baseline, Device, VetoPolicy,
};
use secretary_core::crypto::secret::SecretString;
use secretary_core::sync::{
    commit_with_decisions, prepare_merge, sync_once, DraftMerge, SyncOutcome, SyncState,
    VetoDecision,
};
use secretary_core::unlock::{open_with_password, UnlockedIdentity};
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

/// A copy's record: live, with its fields and their clocks.
fn live(device: [u8; 16], last_mod_ms: u64, fields: &[(&str, &str, u64)]) -> Record {
    let mut record = sync_helpers::live_record(KEPT_RECORD, device, last_mod_ms, "");
    let template = record.fields.remove("k").expect("live_record's field");
    for (name, value, last_mod) in fields {
        let mut field = template.clone();
        field.value = RecordFieldValue::Text(SecretString::from(*value));
        field.last_mod = *last_mod;
        record.fields.insert(name.to_string(), field);
    }
    record
}

/// Three copies of one block, prepared for the merge.
struct ThreeCopies {
    folder: std::path::PathBuf,
    _tmp: tempfile::TempDir,
    block_uuid: [u8; 16],
    identity: UnlockedIdentity,
    draft: DraftMerge,
}

/// Prepare the merge of three copies of one block: the canonical copy holds
/// `local`, a sibling deleted the record at `DELETE_MS`, and a second sibling
/// holds `third` under block clock `third_clock`.
fn prepare_three_copies(
    local: Record,
    third: Vec<Record>,
    third_clock: Vec<VectorClockEntry>,
) -> ThreeCopies {
    let (probe, _probe_tmp) = sync_helpers::fresh_vault_with_clock(Vec::new());
    let block_uuid = sync_helpers::golden_vault_001_first_block_uuid(&probe);
    let mut deleted = live(DELETER, DELETE_MS, &[]);
    deleted.tombstone = true;
    deleted.tombstoned_at_ms = DELETE_MS;

    let (folder, tmp) = sync_helpers::fresh_vault_two_concurrent_blocks(
        block_uuid,
        sync_helpers::BlockCopy {
            records: vec![local],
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
            records: third,
            block_clock: third_clock,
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
    ThreeCopies {
        folder,
        _tmp: tmp,
        block_uuid,
        identity,
        draft,
    }
}

/// Merge the three copies of [`prepare_three_copies`], which must raise no
/// veto. Returns the block as written: its clock in the manifest, and its
/// records.
fn merge_three_copies_without_a_veto(
    local: Record,
    third: Record,
    third_clock: Vec<VectorClockEntry>,
) -> (Vec<VectorClockEntry>, Vec<Record>) {
    let ThreeCopies {
        folder,
        _tmp,
        block_uuid,
        identity,
        draft,
    } = prepare_three_copies(local, vec![third], third_clock);
    assert!(draft.vetoes.is_empty(), "the merged record is live");
    commit_with_decisions(&folder, &identity, draft, Vec::new(), SECOND_MERGE_MS)
        .expect("commit_with_decisions");

    let password = fixtures::golden_vault_001_password();
    let open = open_vault(&folder, Unlocker::Password(&password), None).expect("open_vault");
    let entry = open
        .manifest
        .blocks
        .iter()
        .find(|b| b.block_uuid == block_uuid)
        .expect("block entry");
    let bytes =
        std::fs::read(sync_helpers::block_file_path(&folder, &block_uuid)).expect("read block");
    let records = sync_helpers::decrypt_block_using_open(&open, &bytes)
        .expect("decrypt block")
        .records;
    (entry.vector_clock_summary.clone(), records)
}

/// The third copy had seen the other two and holds the record live again with
/// a newer edit, so the merge adopts it whole and the tombstone has already
/// lost. There is nothing to ask (#763), and the adopted copy is written as it
/// is.
#[test]
fn no_veto_when_the_merge_adopted_a_newer_live_edit() {
    let local = live(
        KEEPER,
        EDIT_MS,
        &[("k", "old", EDIT_MS), ("removed", "gone", EDIT_MS)],
    );
    let mut newer = live(
        SECOND_SIBLING,
        SECOND_EDIT_MS,
        &[("k", "newer", SECOND_EDIT_MS)],
    );
    newer.tombstoned_at_ms = DELETE_MS;
    let adopted_clock = vec![vc(KEEPER), vc(DELETER), vc(SECOND_SIBLING)];

    let (clock, records) =
        merge_three_copies_without_a_veto(local, newer.clone(), adopted_clock.clone());

    // An adopted copy written unchanged keeps its clock (§11.2): a tick here
    // would only make the block concurrent with that copy again.
    assert_eq!(clock, adopted_clock);
    assert_eq!(records, vec![newer], "the adopted edit stands untouched");
}

/// The third copy had seen neither of the others, and its newer edit beats the
/// deletion, so there is nothing to ask (#763). That edit's record is kept
/// whole (#1028): `user`, last written before the deletion, comes back clocked
/// one past it. `note` does not: only the local copy holds it, and that copy
/// lost to the deletion.
#[test]
fn a_concurrent_newer_edit_that_beat_the_deletion_keeps_its_whole_record() {
    let local = live(
        KEEPER,
        EDIT_MS,
        &[("k", "old", EDIT_MS), ("note", "mine", EDIT_MS)],
    );
    let third = live(
        SECOND_SIBLING,
        SECOND_EDIT_MS,
        &[("k", "newer", SECOND_EDIT_MS), ("user", "alice", 50)],
    );

    let (_, records) = merge_three_copies_without_a_veto(local, third, vec![vc(SECOND_SIBLING)]);

    let merged = record(&records, KEPT_RECORD);
    assert!(!merged.tombstone);
    assert_eq!(merged.fields.keys().collect::<Vec<_>>(), ["k", "user"]);
    assert_eq!(text(merged, "k"), "newer");
    assert_eq!(text(merged, "user"), "alice");
    assert_eq!(merged.fields["user"].last_mod, DELETE_MS + 1);
    assert_eq!(
        (merged.last_mod_ms, merged.tombstoned_at_ms),
        (SECOND_EDIT_MS, DELETE_MS)
    );
}

/// The ordinary two-device case (#1028): one device deletes a login, the other
/// changes its password later without having seen that. Whichever device
/// merges, the login keeps its user name, both write the same record, and it
/// survives the next merge with the deletion too.
#[test]
fn an_edit_that_beats_a_deletion_keeps_the_fields_it_did_not_touch() {
    let baseline = {
        let fresh = Baseline::create();
        let mut seed = Device::fork(&fresh, [0x00; 16], 0x55);
        seed.edit_text_field(BLOCK, KEPT_RECORD, "user", "alice", 10);
        baseline_from_seeded(fresh, &seed)
    };
    let mut editor = Device::fork(&baseline, KEEPER, 0xA0);
    let mut deleter = Device::fork(&baseline, DELETER, 0xB0);
    editor.change_text_field(BLOCK, KEPT_RECORD, "password", "new", SECOND_EDIT_MS);
    deleter.tombstone(BLOCK, KEPT_RECORD, DELETE_MS);

    let merge = |canonical: &Device, merger: &Device| {
        let shared = reconcile(canonical, Some(merger), BLOCK);
        sync_as_merger(
            &baseline,
            shared.folder(),
            merger,
            VetoPolicy::NoVetoExpected,
            SECOND_MERGE_MS,
        );
        shared
    };
    let assert_whole = |folder: &std::path::Path, label: &str| {
        let records =
            convergence_helpers::decrypt_block_records(folder, baseline.password(), BLOCK);
        let kept = record(&records, KEPT_RECORD);
        assert!(!kept.tombstone, "{label}");
        assert_eq!(
            kept.fields.keys().collect::<Vec<_>>(),
            ["password", "user"],
            "{label}"
        );
        assert_eq!(text(kept, "user"), "alice", "{label}");
        assert_eq!(text(kept, "password"), "new", "{label}");
    };

    let by_editor = merge(&deleter, &editor);
    let by_deleter = merge(&editor, &deleter);
    assert_whole(by_editor.folder(), "the editor merged");
    assert_whole(by_deleter.folder(), "the deleter merged");
    assert_converged(
        &decrypt_state(&baseline, by_editor.folder(), BLOCK),
        &decrypt_state(&baseline, by_deleter.folder(), BLOCK),
    );

    // The deleting device writes again before it sees that merge.
    let merged = Baseline::from_folder(by_editor.folder(), baseline.password().clone());
    let merged = Device::fork(&merged, KEEPER, 0xA1);
    deleter.add_text_record(BLOCK, OTHER_RECORD, "k", "other", SECOND_EDIT_MS);
    assert_whole(merge(&deleter, &merged).folder(), "a second merge");
}

/// The two folds that must still ask: the deletion is the newest write, and
/// the adopted copy does not hold the record at all, so the merge would drop
/// the local one.
#[test]
fn a_veto_is_still_raised_when_the_merge_does_not_leave_the_record_live() {
    let local = || live(KEEPER, EDIT_MS, &[("k", "mine", EDIT_MS)]);
    let older_ms = DELETE_MS - 1;
    let older = live(SECOND_SIBLING, older_ms, &[("k", "theirs", older_ms)]);
    let dominating = vec![vc(KEEPER), vc(DELETER), vc(SECOND_SIBLING)];

    for (third, clock, label) in [
        (vec![older], vec![vc(SECOND_SIBLING)], "deletion newest"),
        (Vec::new(), dominating, "record absent"),
    ] {
        let vetoes = &prepare_three_copies(local(), third, clock).draft.vetoes;
        assert_eq!(vetoes.len(), 1, "{label}");
        assert_eq!(vetoes[0].record_id, KEPT_RECORD, "{label}");
    }
}
