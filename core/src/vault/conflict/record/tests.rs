use super::*;
use crate::vault::conflict::test_support::{rec, rfield};
use crate::vault::record::RecordFieldValue;

mod death_clock;
mod metadata;

// --- merge_record: basic field LWW --------------------------------

#[test]
fn merge_record_picks_field_with_greater_last_mod() {
    let mut a = rec([1; 16]);
    a.fields.insert(
        "username".to_string(),
        rfield(RecordFieldValue::Text("alice".into()), 100, 1),
    );
    a.last_mod_ms = 100;

    let mut b = rec([1; 16]);
    b.fields.insert(
        "username".to_string(),
        rfield(RecordFieldValue::Text("alice2".into()), 200, 2),
    );
    b.last_mod_ms = 200;

    let m = merge_record(&a, &b);
    assert_eq!(
        m.merged.fields["username"].value,
        RecordFieldValue::Text("alice2".into())
    );
    assert_eq!(m.merged.last_mod_ms, 200);
    assert_eq!(m.collisions.len(), 1);
    assert_eq!(m.collisions[0].field_name, "username");
    assert_eq!(
        m.collisions[0].winner.value,
        RecordFieldValue::Text("alice2".into())
    );
    assert_eq!(
        m.collisions[0].loser.value,
        RecordFieldValue::Text("alice".into())
    );
}

#[test]
fn merge_record_field_tie_picks_smaller_device_uuid() {
    // Same last_mod, different device_uuid → smaller wins per §11
    // pseudocode (`lf if lf.device_uuid < rf.device_uuid else rf`).
    let mut a = rec([1; 16]);
    a.fields.insert(
        "f".to_string(),
        rfield(RecordFieldValue::Text("A".into()), 100, 5),
    );

    let mut b = rec([1; 16]);
    b.fields.insert(
        "f".to_string(),
        rfield(RecordFieldValue::Text("B".into()), 100, 2),
    );

    let m = merge_record(&a, &b);
    assert_eq!(
        m.merged.fields["f"].value,
        RecordFieldValue::Text("B".into()),
        "device_uuid 2 < 5, B wins"
    );
}

#[test]
fn merge_record_no_collision_when_values_match() {
    let mut a = rec([1; 16]);
    a.fields.insert(
        "f".to_string(),
        rfield(RecordFieldValue::Text("same".into()), 100, 1),
    );

    let mut b = rec([1; 16]);
    b.fields.insert(
        "f".to_string(),
        rfield(RecordFieldValue::Text("same".into()), 200, 2),
    );

    let m = merge_record(&a, &b);
    assert!(m.collisions.is_empty(), "identical values do not collide");
}

#[test]
fn merge_record_disjoint_fields_no_collisions() {
    let mut a = rec([1; 16]);
    a.fields.insert(
        "username".to_string(),
        rfield(RecordFieldValue::Text("alice".into()), 100, 1),
    );

    let mut b = rec([1; 16]);
    b.fields.insert(
        "password".to_string(),
        rfield(RecordFieldValue::Text("hunter2".into()), 200, 2),
    );

    let m = merge_record(&a, &b);
    assert_eq!(m.merged.fields.len(), 2);
    assert!(m.merged.fields.contains_key("username"));
    assert!(m.merged.fields.contains_key("password"));
    assert!(m.collisions.is_empty());
}

// --- merge_record: tombstone tie-break ----------------------------

#[test]
fn merge_record_tombstone_wins_on_tie() {
    // Both at last_mod_ms = 100, one tombstone, one live → tombstone
    // wins (§11.3). Merged record has empty fields.
    let mut a = rec([1; 16]);
    a.last_mod_ms = 100;
    a.tombstone = true;

    let mut b = rec([1; 16]);
    b.last_mod_ms = 100;
    b.fields.insert(
        "f".to_string(),
        rfield(RecordFieldValue::Text("v".into()), 100, 2),
    );

    let m = merge_record(&a, &b);
    assert!(m.merged.tombstone);
    assert!(m.merged.fields.is_empty());
    assert_eq!(m.merged.last_mod_ms, 100);
}

#[test]
fn merge_record_live_resurrection_after_strictly_later_edit() {
    // Tombstone at last_mod_ms=5, live at last_mod_ms=9 → live wins.
    // Merged record is live with the live side's fields.
    let mut a = rec([1; 16]);
    a.last_mod_ms = 5;
    a.tombstone = true;

    let mut b = rec([1; 16]);
    b.last_mod_ms = 9;
    b.fields.insert(
        "f".to_string(),
        rfield(RecordFieldValue::Text("v".into()), 9, 2),
    );

    let m = merge_record(&a, &b);
    assert!(!m.merged.tombstone, "live edit after tombstone resurrects");
    assert_eq!(m.merged.last_mod_ms, 9);
    assert_eq!(
        m.merged.fields["f"].value,
        RecordFieldValue::Text("v".into())
    );
}

#[test]
fn merge_record_both_tombstoned_stays_tombstoned() {
    let mut a = rec([1; 16]);
    a.last_mod_ms = 100;
    a.tombstone = true;
    let mut b = rec([1; 16]);
    b.last_mod_ms = 200;
    b.tombstone = true;
    let m = merge_record(&a, &b);
    assert!(m.merged.tombstone);
    assert_eq!(m.merged.last_mod_ms, 200);
    assert!(m.merged.fields.is_empty());
}
