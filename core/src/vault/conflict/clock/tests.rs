use super::*;
use crate::vault::conflict::test_support::entry;

// --- clock_relation ------------------------------------------------

#[test]
fn equal_empty_clocks() {
    assert_eq!(clock_relation(&[], &[]), ClockRelation::Equal);
}

#[test]
fn equal_identical_clocks() {
    let c = vec![entry(1, 3), entry(2, 5)];
    assert_eq!(clock_relation(&c, &c), ClockRelation::Equal);
}

#[test]
fn incoming_dominates_higher_counter() {
    let local = vec![entry(1, 3)];
    let incoming = vec![entry(1, 5)];
    assert_eq!(
        clock_relation(&local, &incoming),
        ClockRelation::IncomingDominates
    );
}

#[test]
fn incoming_dominates_extra_device() {
    // Local has only device 1; incoming has device 1 (same counter)
    // and an additional device 2 (counter 7). Missing-device-as-zero
    // makes this an `IncomingDominates`.
    let local = vec![entry(1, 3)];
    let incoming = vec![entry(1, 3), entry(2, 7)];
    assert_eq!(
        clock_relation(&local, &incoming),
        ClockRelation::IncomingDominates
    );
}

#[test]
fn incoming_dominated_lower_counter() {
    let local = vec![entry(1, 5)];
    let incoming = vec![entry(1, 3)];
    assert_eq!(
        clock_relation(&local, &incoming),
        ClockRelation::IncomingDominated
    );
}

#[test]
fn incoming_dominated_extra_device_locally() {
    // Mirror of the IncomingDominates extra-device case.
    let local = vec![entry(1, 3), entry(2, 7)];
    let incoming = vec![entry(1, 3)];
    assert_eq!(
        clock_relation(&local, &incoming),
        ClockRelation::IncomingDominated
    );
}

#[test]
fn concurrent_when_each_side_has_a_higher_counter() {
    let local = vec![entry(1, 5), entry(2, 3)];
    let incoming = vec![entry(1, 3), entry(2, 5)];
    assert_eq!(clock_relation(&local, &incoming), ClockRelation::Concurrent);
}

#[test]
fn concurrent_when_each_side_has_a_unique_device() {
    let local = vec![entry(1, 3)];
    let incoming = vec![entry(2, 5)];
    assert_eq!(clock_relation(&local, &incoming), ClockRelation::Concurrent);
}

#[test]
fn relation_is_anti_symmetric() {
    // Swapping arguments swaps Dominates ↔ Dominated, leaves
    // Equal / Concurrent fixed.
    let a = vec![entry(1, 3)];
    let b = vec![entry(1, 5)];
    assert_eq!(clock_relation(&a, &b), ClockRelation::IncomingDominates);
    assert_eq!(clock_relation(&b, &a), ClockRelation::IncomingDominated);

    let c = vec![entry(1, 5), entry(2, 3)];
    let d = vec![entry(1, 3), entry(2, 5)];
    assert_eq!(clock_relation(&c, &d), ClockRelation::Concurrent);
    assert_eq!(clock_relation(&d, &c), ClockRelation::Concurrent);
}

// --- merge_vector_clocks -------------------------------------------

#[test]
fn merge_empty_clocks_yields_empty() {
    assert_eq!(merge_vector_clocks(&[], &[]), Vec::new());
}

#[test]
fn merge_takes_max_per_device() {
    let a = vec![entry(1, 3), entry(2, 9)];
    let b = vec![entry(1, 5), entry(2, 7)];
    let merged = merge_vector_clocks(&a, &b);
    assert_eq!(merged, vec![entry(1, 5), entry(2, 9)]);
}

#[test]
fn merge_unions_devices() {
    let a = vec![entry(1, 3)];
    let b = vec![entry(2, 5)];
    let merged = merge_vector_clocks(&a, &b);
    assert_eq!(merged, vec![entry(1, 3), entry(2, 5)]);
}

#[test]
fn merge_is_sorted_ascending_by_device_uuid() {
    // Inputs intentionally unsorted; output must be sorted.
    let a = vec![entry(5, 1), entry(2, 1), entry(8, 1)];
    let b = vec![entry(3, 1), entry(1, 1)];
    let merged = merge_vector_clocks(&a, &b);
    let device_uuids: Vec<[u8; 16]> = merged.iter().map(|e| e.device_uuid).collect();
    let mut sorted = device_uuids.clone();
    sorted.sort();
    assert_eq!(device_uuids, sorted);
    assert_eq!(merged.len(), 5);
}

#[test]
fn merge_idempotent() {
    let a = vec![entry(1, 3), entry(2, 5)];
    // Output may be re-sorted vs input; sort the input the same way
    // before comparing so we test "merge yields the canonical form".
    let mut a_sorted = a.clone();
    a_sorted.sort_by_key(|x| x.device_uuid);
    assert_eq!(merge_vector_clocks(&a, &a), a_sorted);
}

#[test]
fn merge_commutative() {
    let a = vec![entry(1, 3), entry(2, 9)];
    let b = vec![entry(1, 5), entry(2, 7)];
    assert_eq!(merge_vector_clocks(&a, &b), merge_vector_clocks(&b, &a));
}

#[test]
fn merge_associative() {
    let a = vec![entry(1, 3), entry(2, 1)];
    let b = vec![entry(1, 5), entry(3, 4)];
    let c = vec![entry(2, 8), entry(3, 2)];
    let left = merge_vector_clocks(&merge_vector_clocks(&a, &b), &c);
    let right = merge_vector_clocks(&a, &merge_vector_clocks(&b, &c));
    assert_eq!(left, right);
}
