use super::*;
use crate::vault::conflict::test_support::{entry, pt, rec, rfield};
use crate::vault::record::RecordFieldValue;

// --- merge_block: dispatch on relation ---------------------------

#[test]
fn merge_block_uuid_mismatch_is_typed_error() {
    let a = pt([1; 16]);
    let b = pt([2; 16]);
    let err = merge_block(&a, &[], &b, &[], [9; 16]).expect_err("should error");
    match err {
        ConflictError::BlockUuidMismatch { local, remote } => {
            assert_eq!(local, [1; 16]);
            assert_eq!(remote, [2; 16]);
        }
        ConflictError::ClockOverflow { .. } => panic!("wrong variant"),
    }
}

#[test]
fn merge_block_equal_relation_returns_local_unchanged() {
    let a = pt([5; 16]);
    let clock = vec![entry(1, 3)];
    let m = merge_block(&a, &clock, &a, &clock, [9; 16]).expect("ok");
    assert_eq!(m.relation, ClockRelation::Equal);
    assert_eq!(m.merged, a);
    assert_eq!(m.vector_clock, clock);
    assert!(m.collisions.is_empty());
}

#[test]
fn merge_block_incoming_dominates_returns_remote() {
    let a = pt([5; 16]);
    let mut b = pt([5; 16]);
    b.block_name = "newer".to_string();
    let local_clock = vec![entry(1, 3)];
    let remote_clock = vec![entry(1, 5)];
    let m = merge_block(&a, &local_clock, &b, &remote_clock, [9; 16]).expect("ok");
    assert_eq!(m.relation, ClockRelation::IncomingDominates);
    assert_eq!(m.merged, b, "remote (incoming) is the dominant side");
    assert_eq!(m.vector_clock, remote_clock);
    assert!(m.collisions.is_empty());
}

#[test]
fn merge_block_incoming_dominated_returns_local() {
    let mut a = pt([5; 16]);
    a.block_name = "ours".to_string();
    let b = pt([5; 16]);
    let local_clock = vec![entry(1, 5)];
    let remote_clock = vec![entry(1, 3)];
    let m = merge_block(&a, &local_clock, &b, &remote_clock, [9; 16]).expect("ok");
    assert_eq!(m.relation, ClockRelation::IncomingDominated);
    assert_eq!(m.merged, a, "local is the dominant side");
    assert_eq!(m.vector_clock, local_clock);
}

#[test]
fn merge_block_concurrent_unions_disjoint_records() {
    let mut a = pt([5; 16]);
    let mut record_a = rec([10; 16]);
    record_a.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("alice".into()), 50, 1),
    );
    a.records.push(record_a);

    let mut b = pt([5; 16]);
    let mut record_b = rec([20; 16]);
    record_b.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("bob".into()), 60, 2),
    );
    b.records.push(record_b);

    let local_clock = vec![entry(1, 1)];
    let remote_clock = vec![entry(2, 1)];
    let m = merge_block(&a, &local_clock, &b, &remote_clock, [9; 16]).expect("ok");
    assert_eq!(m.relation, ClockRelation::Concurrent);
    assert_eq!(m.merged.records.len(), 2);
    // Records sorted ascending by record_uuid: [10;16] before [20;16].
    assert_eq!(m.merged.records[0].record_uuid, [10; 16]);
    assert_eq!(m.merged.records[1].record_uuid, [20; 16]);
    assert!(m.collisions.is_empty(), "disjoint records do not collide");
    // vector_clock = max(local, remote) + 1 for merging device [9; 16].
    assert_eq!(m.vector_clock.len(), 3);
}

#[test]
fn merge_block_concurrent_collision_surfaces_record_uuid() {
    // Same record_uuid in both sides with conflicting values.
    let mut a = pt([5; 16]);
    let mut record_a = rec([10; 16]);
    record_a.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("v1".into()), 100, 1),
    );
    a.records.push(record_a);

    let mut b = pt([5; 16]);
    let mut record_b = rec([10; 16]);
    record_b.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("v2".into()), 200, 2),
    );
    b.records.push(record_b);

    let local_clock = vec![entry(1, 1)];
    let remote_clock = vec![entry(2, 1)];
    let m = merge_block(&a, &local_clock, &b, &remote_clock, [9; 16]).expect("ok");
    assert_eq!(m.relation, ClockRelation::Concurrent);
    assert_eq!(m.merged.records.len(), 1);
    assert_eq!(
        m.merged.records[0].fields["u"].value,
        RecordFieldValue::Text("v2".into())
    );
    assert_eq!(m.collisions.len(), 1);
    assert_eq!(m.collisions[0].record_uuid, [10; 16]);
    assert_eq!(m.collisions[0].field_collisions.len(), 1);
    assert_eq!(m.collisions[0].field_collisions[0].field_name, "u");
}

#[test]
fn merge_block_concurrent_ticks_merging_device() {
    let a = pt([5; 16]);
    let b = pt([5; 16]);
    let local_clock = vec![entry(1, 3)];
    let remote_clock = vec![entry(2, 4)];
    let merging_device = [9; 16];
    let m = merge_block(&a, &local_clock, &b, &remote_clock, merging_device).expect("ok");
    assert_eq!(m.relation, ClockRelation::Concurrent);
    // Merged clock has entries for devices 1, 2, and 9 — and
    // device 9's counter is 1 (fresh entry).
    let merging_entry = m
        .vector_clock
        .iter()
        .find(|e| e.device_uuid == merging_device)
        .expect("merging device is present");
    assert_eq!(merging_entry.counter, 1);
}

#[test]
fn merge_block_concurrent_block_metadata_takes_max_and_lex_larger() {
    let mut a = pt([5; 16]);
    a.block_version = 1;
    a.schema_version = 2;
    a.block_name = "abc".into();
    let mut b = pt([5; 16]);
    b.block_version = 2;
    b.schema_version = 1;
    b.block_name = "abd".into();

    let local_clock = vec![entry(1, 1)];
    let remote_clock = vec![entry(2, 1)];
    let m = merge_block(&a, &local_clock, &b, &remote_clock, [9; 16]).expect("ok");
    assert_eq!(m.merged.block_version, 2, "max of versions");
    assert_eq!(m.merged.schema_version, 2, "max of schema versions");
    assert_eq!(m.merged.block_name, "abd", "lex-larger block_name");
}

#[test]
fn merge_block_concurrent_commutative_basic() {
    // Hand-crafted: two records, one collision, two block-metadata
    // ties broken by deterministic rules → merge(a, b) == merge(b, a).
    let mut a = pt([5; 16]);
    a.block_name = "abc".into();
    let mut record_a1 = rec([10; 16]);
    record_a1.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("v1".into()), 100, 1),
    );
    a.records.push(record_a1);

    let mut b = pt([5; 16]);
    b.block_name = "abd".into();
    let mut record_b1 = rec([10; 16]);
    record_b1.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("v2".into()), 200, 2),
    );
    b.records.push(record_b1);
    let mut record_b2 = rec([20; 16]);
    record_b2.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("only-b".into()), 50, 2),
    );
    b.records.push(record_b2);

    let local_clock = vec![entry(1, 1)];
    let remote_clock = vec![entry(2, 1)];
    let merging_device = [9; 16];
    let ab = merge_block(&a, &local_clock, &b, &remote_clock, merging_device).expect("ok");
    let ba = merge_block(&b, &remote_clock, &a, &local_clock, merging_device).expect("ok");
    assert_eq!(ab, ba, "merge_block is commutative for Concurrent relation");
}

#[test]
fn merge_block_concurrent_idempotent_basic() {
    let mut a = pt([5; 16]);
    let mut record_a = rec([10; 16]);
    record_a.fields.insert(
        "u".into(),
        rfield(RecordFieldValue::Text("v".into()), 100, 1),
    );
    a.records.push(record_a);
    let clock = vec![entry(1, 1)];
    let m = merge_block(&a, &clock, &a, &clock, [9; 16]).expect("ok");
    // Equal relation, no clock tick, no collisions.
    assert_eq!(m.relation, ClockRelation::Equal);
    assert_eq!(m.merged, a);
    assert_eq!(m.vector_clock, clock);
    assert!(m.collisions.is_empty());
}
