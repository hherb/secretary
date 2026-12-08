use super::*;

// --- merge_record: commutativity sanity --------------------------

#[test]
fn merge_record_commutative_basic() {
    // Hand-crafted example with two collisions and full metadata.
    let mut a = rec([7; 16]);
    a.record_type = "login".into();
    a.created_at_ms = 50;
    a.last_mod_ms = 200;
    a.tags = vec!["home".into()];
    a.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("alice".into()), 200, 1),
    );
    a.fields.insert(
        "p".to_string(),
        rfield(RecordFieldValue::Text("pass-a".into()), 100, 1),
    );

    let mut b = rec([7; 16]);
    b.record_type = "login".into();
    b.created_at_ms = 60;
    b.last_mod_ms = 300;
    b.tags = vec!["work".into()];
    b.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("ALICE".into()), 300, 2),
    );
    b.fields.insert(
        "p".to_string(),
        rfield(RecordFieldValue::Text("pass-b".into()), 200, 2),
    );

    let ab = merge_record(&a, &b);
    let ba = merge_record(&b, &a);
    assert_eq!(ab, ba, "merge_record is commutative");
}

#[test]
fn merge_record_idempotent_basic() {
    let mut a = rec([3; 16]);
    a.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("alice".into()), 100, 1),
    );
    a.tags = vec!["x".into(), "y".into()];
    a.last_mod_ms = 100;
    let m = merge_record(&a, &a);
    assert_eq!(m.merged, a);
    assert!(m.collisions.is_empty(), "merge(a, a) yields no collisions");
}

// --- §11.3 staleness filter (death clock) ------------------------

#[test]
fn merge_record_propagates_death_clock_via_max() {
    let mut a = rec([3; 16]);
    a.last_mod_ms = 100;
    a.tombstoned_at_ms = 50;
    let mut b = rec([3; 16]);
    b.last_mod_ms = 200;
    b.tombstoned_at_ms = 80;
    let m = merge_record(&a, &b);
    assert_eq!(
        m.merged.tombstoned_at_ms, 80,
        "max(50, 80) = 80; the death clock advances monotonically"
    );
}

#[test]
fn merge_record_drops_stale_field_below_death_clock() {
    // local: live, last_mod_ms=200, fields={"u" with last_mod=10},
    // tombstoned_at_ms=0 (this device never observed a tombstone).
    // remote: live, last_mod_ms=200, fields={}, tombstoned_at_ms=100
    // (this device observed a tombstone at T=100).
    // After merge, the death clock advances to 100 and the local
    // "u" field (last_mod=10 ≤ 100) is dropped — it predates the
    // observed tombstone.
    let mut a = rec([3; 16]);
    a.last_mod_ms = 200;
    a.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("stale".into()), 10, 1),
    );
    let mut b = rec([3; 16]);
    b.last_mod_ms = 200;
    b.tombstoned_at_ms = 100;
    let m = merge_record(&a, &b);
    assert!(!m.merged.tombstone, "merged record is live");
    assert_eq!(m.merged.tombstoned_at_ms, 100, "death clock = 100");
    assert!(
        m.merged.fields.is_empty(),
        "field with last_mod=10 ≤ 100 dropped by staleness filter"
    );
}

#[test]
fn merge_record_keeps_field_above_death_clock() {
    // Same setup as above, but the field's last_mod is *strictly
    // above* the merged death clock — it is a post-resurrection
    // edit that survives.
    let mut a = rec([3; 16]);
    a.last_mod_ms = 200;
    a.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("survives".into()), 150, 1),
    );
    let mut b = rec([3; 16]);
    b.last_mod_ms = 200;
    b.tombstoned_at_ms = 100;
    let m = merge_record(&a, &b);
    assert_eq!(
        m.merged.fields["u"].value,
        RecordFieldValue::Text("survives".into()),
        "field with last_mod=150 > 100 (death clock) survives"
    );
}

#[test]
fn merge_record_field_at_death_clock_exactly_is_dropped() {
    // The boundary: `field.last_mod ≤ death_clock` drops the
    // field. A field with last_mod exactly equal to the death
    // clock is therefore stale (the tombstone observation
    // happened "at" this timestamp).
    let mut a = rec([3; 16]);
    a.last_mod_ms = 200;
    a.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("v".into()), 100, 1),
    );
    let mut b = rec([3; 16]);
    b.last_mod_ms = 200;
    b.tombstoned_at_ms = 100;
    let m = merge_record(&a, &b);
    assert!(
        m.merged.fields.is_empty(),
        "field.last_mod == death_clock is stale (≤ rule)"
    );
}

#[test]
fn merge_record_resurrection_preserves_death_clock() {
    // Resurrection scenario: a tombstoned record meets a live
    // record edited *strictly after* the tombstone. The merged
    // record is live; its death clock equals the original
    // tombstone time (preserved across resurrection).
    let mut a = rec([3; 16]);
    a.last_mod_ms = 50;
    a.tombstone = true;
    a.tombstoned_at_ms = 50;
    let mut b = rec([3; 16]);
    b.last_mod_ms = 100;
    b.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("resurrected".into()), 100, 2),
    );
    let m = merge_record(&a, &b);
    assert!(!m.merged.tombstone);
    assert_eq!(m.merged.last_mod_ms, 100);
    assert_eq!(m.merged.tombstoned_at_ms, 50, "death clock preserved");
    assert_eq!(
        m.merged.fields["u"].value,
        RecordFieldValue::Text("resurrected".into()),
        "post-tombstone field survives the staleness filter"
    );
}

#[test]
fn merge_record_three_way_associative_under_tombstone_history() {
    // The associativity gap that motivated the death-clock fix.
    // a: live with field "u" at last_mod=5.
    // b: tombstone at last_mod_ms=7, tombstoned_at_ms=7.
    // c: live at last_mod_ms=9, never observed b's tombstone
    //    (tombstoned_at_ms=0).
    // Path 1 — merge(merge(a, b), c): tombstone wins first,
    // collapsing "u". Then live wins over tombstone, but the
    // death clock advances to 7 in the intermediate state and
    // the staleness filter keeps "u" gone.
    // Path 2 — merge(a, merge(b, c)): live wins first, but the
    // intermediate state carries tombstoned_at_ms=7. Merging
    // with `a` then drops "u" (last_mod=5 ≤ 7).
    // Both paths converge on the same persisted record.
    let mut a = rec([3; 16]);
    a.last_mod_ms = 5;
    a.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("pre".into()), 5, 1),
    );

    let mut b = rec([3; 16]);
    b.last_mod_ms = 7;
    b.tombstone = true;
    b.tombstoned_at_ms = 7;

    let mut c = rec([3; 16]);
    c.last_mod_ms = 9;
    // c is live; never observed b → tombstoned_at_ms = 0.

    let path_1 = merge_record(&merge_record(&a, &b).merged, &c).merged;
    let path_2 = merge_record(&a, &merge_record(&b, &c).merged).merged;

    assert_eq!(path_1, path_2, "associative under mixed tombstone history");
    assert!(!path_1.tombstone);
    assert!(
        path_1.fields.is_empty(),
        "field 'u' (last_mod=5) is dropped by death clock = 7"
    );
    assert_eq!(path_1.tombstoned_at_ms, 7);
    assert_eq!(path_1.last_mod_ms, 9);
}
