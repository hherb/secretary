use super::*;
use crate::vault::record::UnknownValue;

// --- merge_record: metadata -------------------------------------

#[test]
fn merge_record_created_at_ms_is_min() {
    let mut a = rec([1; 16]);
    a.created_at_ms = 50;
    let mut b = rec([1; 16]);
    b.created_at_ms = 100;
    let m = merge_record(&a, &b);
    assert_eq!(m.merged.created_at_ms, 50);
}

#[test]
fn merge_record_last_mod_ms_is_max() {
    let mut a = rec([1; 16]);
    a.last_mod_ms = 50;
    let mut b = rec([1; 16]);
    b.last_mod_ms = 100;
    let m = merge_record(&a, &b);
    assert_eq!(m.merged.last_mod_ms, 100);
}

#[test]
fn merge_record_tags_take_set_union_on_tie() {
    let mut a = rec([1; 16]);
    a.last_mod_ms = 100;
    a.tags = vec!["work".into(), "shared".into()];
    let mut b = rec([1; 16]);
    b.last_mod_ms = 100;
    b.tags = vec!["personal".into(), "shared".into()];
    let m = merge_record(&a, &b);
    assert_eq!(
        m.merged.tags,
        vec![
            "personal".to_string(),
            "shared".to_string(),
            "work".to_string()
        ],
        "set union sorted lex"
    );
}

#[test]
fn merge_record_record_type_lex_larger_on_tie() {
    // §11.1 normal rule (no tombstone): lex-larger UTF-8 wins on
    // last_mod_ms tie.
    let mut a = rec([1; 16]);
    a.record_type = "abc".into();
    a.last_mod_ms = 100;
    let mut b = rec([1; 16]);
    b.record_type = "abd".into();
    b.last_mod_ms = 100;
    let m = merge_record(&a, &b);
    assert_eq!(m.merged.record_type, "abd", "abd > abc, abd wins on tie");
}

#[test]
fn merge_record_type_tombstone_override_picks_tombstoning_side() {
    // §11.3 identity-metadata override: when one side tombstones
    // and last_mod_ms ties, the tombstoning side's record_type
    // wins regardless of lex order. Without the override, §11.1
    // would pick "secure_note" (lex-larger). With the override,
    // the local tombstoning side's "login" wins because the
    // merged record reflects the deleter's view of the record.
    let mut local = rec([1; 16]);
    local.record_type = "login".into();
    local.last_mod_ms = 100;
    local.tombstone = true;
    local.tombstoned_at_ms = 100;
    local.fields.clear();

    let mut remote = rec([1; 16]);
    remote.record_type = "secure_note".into();
    remote.last_mod_ms = 100;

    let m = merge_record(&local, &remote);
    assert!(m.merged.tombstone, "tombstone-on-tie wins");
    assert_eq!(
        m.merged.record_type, "login",
        "tombstoning side's record_type wins per §11.3 override, \
         even though §11.1 lex-larger would have picked 'secure_note'"
    );
}

#[test]
fn merge_record_unknown_excluded_from_tombstone_override() {
    use ciborium::Value;
    // §11.3 carve-out: record-level `unknown` is NOT subject to the
    // identity-metadata override. Even on a `*Wins` outcome, the
    // per-key §11.1 lattice join applies — disjoint keys from both
    // sides survive. Wholesale-take would have broken CRDT
    // associativity for non-empty `unknown` (a tombstone in one
    // merge order swallowing keys that another order preserves).
    let mut local = rec([1; 16]);
    local.last_mod_ms = 100;
    local.tombstone = true;
    local.tombstoned_at_ms = 100;
    local.fields.clear();
    let mut local_bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Integer(7u64.into()), &mut local_bytes).unwrap();
    local.unknown.insert(
        "v2_local_only".to_string(),
        UnknownValue::from_canonical_cbor(&local_bytes).unwrap(),
    );

    let mut remote = rec([1; 16]);
    remote.last_mod_ms = 100;
    let mut remote_bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Integer(99u64.into()), &mut remote_bytes).unwrap();
    remote.unknown.insert(
        "v2_remote_only".to_string(),
        UnknownValue::from_canonical_cbor(&remote_bytes).unwrap(),
    );

    let m = merge_record(&local, &remote);
    assert!(m.merged.tombstone);
    assert_eq!(
        m.merged.unknown.len(),
        2,
        "both sides' unknown keys survive the per-key lattice join"
    );
    assert!(
        m.merged.unknown.contains_key("v2_local_only"),
        "tombstoning side's unknown key preserved"
    );
    assert!(
        m.merged.unknown.contains_key("v2_remote_only"),
        "live side's unknown key preserved (not dropped by override)"
    );
}

#[test]
fn merge_record_clamps_malformed_tombstone_dc_upward() {
    // A malformed input has `tombstone=true` but `tombstoned_at_ms=0`
    // (violating the §11.5 invariant that tombstoned_at_ms ==
    // last_mod_ms when tombstoned). Without the defensive clamp,
    // the death clock would not advance to local.last_mod_ms=200,
    // and remote's "u" field at last_mod=10 would survive the
    // staleness filter despite being below the (correct) death
    // clock of 200.
    let mut local = rec([1; 16]);
    local.tombstone = true;
    local.last_mod_ms = 200;
    local.tombstoned_at_ms = 0; // malformed: should equal last_mod_ms

    let mut remote = rec([1; 16]);
    remote.last_mod_ms = 200;
    remote.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("stale".into()), 10, 2),
    );

    let m = merge_record(&local, &remote);
    // Tombstone wins on tie. fields cleared regardless.
    assert!(m.merged.tombstone);
    assert!(m.merged.fields.is_empty());
    // Defensive clamp: merged.tombstoned_at_ms reflects the
    // tombstoning side's true death-clock (last_mod_ms=200), not
    // the malformed 0. This propagates to downstream merges.
    assert_eq!(
        m.merged.tombstoned_at_ms, 200,
        "death clock clamped upward from malformed 0"
    );
}

#[test]
fn merge_record_clamp_subsequent_merge_drops_stale_field_correctly() {
    // Stronger version: confirm the clamp's effect propagates.
    // After merging a malformed tombstone with a live record,
    // the merged record's death clock should be high enough that
    // a subsequent merge with a third (live, tombstoned_at_ms=0)
    // replica drops stale pre-tombstone fields.
    let mut malformed_tomb = rec([1; 16]);
    malformed_tomb.tombstone = true;
    malformed_tomb.last_mod_ms = 200;
    malformed_tomb.tombstoned_at_ms = 0; // hostile: should be 200

    let mut second_replica = rec([1; 16]);
    second_replica.last_mod_ms = 300;
    // (No fields here — just establishes a live replica.)

    let mut third_replica = rec([1; 16]);
    third_replica.last_mod_ms = 200;
    third_replica.fields.insert(
        "stale".to_string(),
        rfield(RecordFieldValue::Text("pre-tombstone".into()), 50, 3),
    );

    // Merge tombstone with second_replica → should clamp DC to 200
    // and result in live(300) with tombstoned_at_ms=200.
    let step1 = merge_record(&malformed_tomb, &second_replica).merged;
    assert!(!step1.tombstone);
    assert_eq!(
        step1.tombstoned_at_ms, 200,
        "clamp propagates the corrected DC"
    );

    // Now merge with third_replica's stale field. The DC=200 must
    // drop the field (last_mod=50 ≤ 200).
    let step2 = merge_record(&step1, &third_replica).merged;
    assert!(
        step2.fields.is_empty(),
        "stale field correctly dropped because clamp ensured DC=200 propagated"
    );
}

#[test]
fn merge_record_clamps_malformed_live_tombstoned_at_ms_downward() {
    // The mirror malformation of the tombstoned-input clamp: a
    // hostile peer ships a *live* record with
    // `tombstoned_at_ms > last_mod_ms`, violating the §11.5
    // invariant `tombstoned_at_ms ≤ last_mod_ms` (always). Without
    // a downward clamp, the merged death clock would propagate
    // the inflated value via `max`, and the §11.3 staleness
    // filter would drop legitimate fields on the honest side.
    //
    // With `tombstoned_at_ms = u64::MAX`, the inflation drops
    // every field with `last_mod < u64::MAX` — a deniable
    // data-loss attack from a single malformed sync packet.
    let mut hostile = rec([1; 16]);
    hostile.last_mod_ms = 1000;
    hostile.tombstoned_at_ms = u64::MAX; // malformed
                                         // Hostile carries no fields itself.

    let mut honest = rec([1; 16]);
    honest.last_mod_ms = 1000;
    honest.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("legit".into()), 500, 2),
    );

    let m = merge_record(&hostile, &honest);
    assert!(!m.merged.tombstone, "both live, merged is live");
    // Defensive clamp: hostile's tombstoned_at_ms was clamped
    // down to its own last_mod_ms (1000). Honest's was 0 (well-
    // formed). Merged death clock = max(1000, 0) = 1000.
    assert_eq!(
        m.merged.tombstoned_at_ms, 1000,
        "death clock clamped down from u64::MAX to last_mod_ms"
    );
    // The honest field at last_mod=500 is below the (clamped)
    // death clock of 1000, so it's still dropped — but the
    // *attack surface is bounded* by the hostile peer's own
    // last_mod_ms, not by their forged death clock. Without the
    // clamp, every field in the universe with last_mod < u64::MAX
    // would have been dropped.
    assert!(
        m.merged.fields.is_empty(),
        "field at last_mod=500 ≤ clamped DC=1000 dropped"
    );
}

#[test]
fn merge_record_clamp_bounds_death_clock_attack_to_hostile_last_mod() {
    // Demonstrates that the live-record clamp bounds a hostile
    // peer's death-clock attack to their *own* last_mod_ms,
    // protecting any field with last_mod strictly greater than
    // the hostile peer's last_mod_ms — even when the hostile
    // peer claims `tombstoned_at_ms = u64::MAX`.
    let mut hostile = rec([1; 16]);
    hostile.last_mod_ms = 100;
    hostile.tombstoned_at_ms = u64::MAX; // malformed

    let mut honest = rec([1; 16]);
    honest.last_mod_ms = 1000;
    honest.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("survives".into()), 500, 2),
    );

    let m = merge_record(&hostile, &honest);
    assert!(!m.merged.tombstone);
    // Clamp: hostile's DC drops to its last_mod_ms = 100. Honest's
    // DC = 0. Merged DC = max(100, 0) = 100.
    assert_eq!(m.merged.tombstoned_at_ms, 100);
    // The honest field at last_mod=500 > clamped DC=100 SURVIVES.
    // Without the clamp, the merged DC would be u64::MAX and the
    // field would be wiped.
    assert_eq!(
        m.merged.fields["u"].value,
        RecordFieldValue::Text("survives".into()),
        "field at last_mod=500 > clamped DC=100 survives the attack"
    );
}

#[test]
fn merge_record_clamps_malformed_tombstone_dc_above_last_mod_downward() {
    // §11.5: `tombstone == true ⇒ tombstoned_at_ms == last_mod_ms`.
    // A tombstoned input with `tombstoned_at_ms > last_mod_ms`
    // violates the invariant in the *upward* direction. Before
    // this commit the clamp was one-sided (`max(DC, last_mod_ms)`,
    // which never lowered DC), so an inflated DC on a tombstoned
    // input propagated through merge unchanged.
    //
    // The bidirectional clamp now forces tombstoned inputs to
    // exactly `tombstoned_at_ms == last_mod_ms`, defending against
    // hostile inflation in either direction.
    let mut hostile_tomb = rec([1; 16]);
    hostile_tomb.tombstone = true;
    hostile_tomb.last_mod_ms = 100;
    hostile_tomb.tombstoned_at_ms = u64::MAX - 1; // malformed: DC > last_mod_ms

    let mut honest_live = rec([1; 16]);
    honest_live.last_mod_ms = 1000;
    honest_live.fields.insert(
        "u".to_string(),
        rfield(RecordFieldValue::Text("survives".into()), 500, 2),
    );

    let m = merge_record(&hostile_tomb, &honest_live);
    // Live wins (T_l=1000 > T_d=100). Merged is live.
    assert!(!m.merged.tombstone, "live wins, T_l > T_d");
    // Tombstoned hostile input clamped to its own last_mod_ms=100.
    // Merged DC = max(100, 0) = 100.
    assert_eq!(
        m.merged.tombstoned_at_ms, 100,
        "tombstoned input clamped down to its last_mod_ms"
    );
    // Honest field at last_mod=500 > clamped DC=100 SURVIVES.
    assert_eq!(
        m.merged.fields["u"].value,
        RecordFieldValue::Text("survives".into()),
        "honest field at last_mod=500 > clamped DC=100 survives"
    );
}

#[test]
fn merge_record_type_tombstone_lost_falls_back_to_lww() {
    // Override applies only to *Wins* outcomes. In a Lost outcome
    // (live wins, T_l > T_d strictly) the §11.1 normal rule
    // applies, which picks the side with greater last_mod_ms —
    // happens to coincide with "live side" in the Lost case but
    // the routing is via §11.1, not the override.
    let mut local = rec([1; 16]);
    local.record_type = "login".into();
    local.last_mod_ms = 50;
    local.tombstone = true;
    local.tombstoned_at_ms = 50;

    let mut remote = rec([1; 16]);
    remote.record_type = "secure_note".into();
    remote.last_mod_ms = 100;

    let m = merge_record(&local, &remote);
    assert!(!m.merged.tombstone, "live wins, T_l > T_d");
    assert_eq!(
        m.merged.record_type, "secure_note",
        "live side wins via §11.1 (greater last_mod_ms), not via override"
    );
}
