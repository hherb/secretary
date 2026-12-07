//! Encoder tests: the #547 byte-identity oracle and #586's duplicate-key
//! rejection on the record path.

use crate::vault::record::test_support::*;
use crate::vault::record::*;

use crate::vault::canonical::encode_canonical_map;

/// #547: encoding a record must not copy its field plaintext out of the
/// `SecretString` wrapper. The copy is not directly observable, so this
/// test pins the OBSERVABLE consequence of the borrowing encoder: the
/// bytes are unchanged from what the owned encoder produced.
///
/// Runs against every `(tags_present, tombstone_state)` combination —
/// six in total, `tags_present ∈ {false, true}` crossed with all three
/// `TombstoneState` arms. `tags`, `tombstone` and `tombstoned_at_ms`
/// each have their OWN independent §6.3 "absent on the wire when
/// default" rule in `record_to_canonical`, and driving them from a
/// single coupled flag (an earlier version of this fixture did exactly
/// that) leaves two classes of bug invisible: a plain omission bug
/// (never observing the "present" or the "absent" side of one
/// conditional) AND a CROSS-WIRING bug, where one guard is
/// accidentally gated on a DIFFERENT field's default-ness — under a
/// coupled fixture `record.tombstone` and `record.tombstoned_at_ms !=
/// 0` are always equal, so swapping which one gates the `tombstone`
/// wire-emission is byte-invisible. `TombstoneState::Resurrected`
/// (`tombstone == false`, `tombstoned_at_ms != 0`) is what makes that
/// swap visible. That was confirmed by mutation during review: the
/// cross-wiring bug was planted deliberately and this loop caught it
/// where the single-flag version could not have. (The conclusion is
/// inlined rather than cited — this pointed at
/// `task-4-report.md`'s fix-round-1 section until the #575 review, and
/// the per-task SDD reports live under a gitignored `.superpowers/`,
/// so they are not in the repo to be read.)
///
/// Uses a runtime-random record (see `random_record`) rather than a
/// pasted literal expectation, so this test does not itself become
/// stale documentation the moment either encoder changes.
#[test]
fn record_to_canonical_matches_the_owned_encoder_byte_for_byte() {
    let mut rng = rand_core::OsRng;

    for tags_present in [false, true] {
        for tombstone_state in [
            TombstoneState::Live,
            TombstoneState::Resurrected,
            TombstoneState::Tombstoned,
        ] {
            let record = random_record(&mut rng, tags_present, tombstone_state);

            let via_canonical = encode(&record).expect("encode");

            // Rebuild the same map the OWNED path built, and encode it
            // the old way. Both must agree, which is what makes the
            // borrowing encoder a safe substitution rather than a
            // format change.
            let owned_entries = owned_record_entries_for_test(&record);
            let via_owned = encode_canonical_map(&owned_entries).expect("owned encode");

            assert_eq!(
                via_canonical.expose(),
                via_owned.as_slice(),
                "the borrowing encoder changed the bytes — the on-disk \
                 format moved (tags_present={tags_present}, \
                 tombstone_state={tombstone_state:?})"
            );
        }
    }
}

/// **The end-to-end half of #586 on the RECORD path.** `to_canonical_vec`
/// is shared by four encoders; a check that only the manifest exercises
/// is a check three callers are trusting on someone else's evidence.
/// `Record::unknown` is a forward-compat bag whose keys are runtime
/// data, so one colliding with a known §6.3 key is the same reachable
/// shape the manifest test drives — and `record::encode` runs per record
/// per save, so this arm reaches the FFI record-edit surface.
#[test]
fn record_encode_rejects_an_unknown_key_colliding_with_a_known_one() {
    let mut record = sample_record();
    record.unknown.insert(
        KEY_RECORD_UUID.to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical uint 1"),
    );

    match encode(&record) {
        Err(RecordError::CanonicalDuplicateKey { .. }) => {}
        other => panic!(
            "expected CanonicalDuplicateKey, got {}",
            match other {
                Ok(_) => "a successfully encoded AMBIGUOUS body".to_string(),
                Err(e) => format!("{e}"),
            }
        ),
    }
}

/// The control: `sample_record` itself must still encode, or the test
/// above would pass against an encoder that rejected every record.
#[test]
fn record_encode_still_accepts_a_non_colliding_unknown_key() {
    let mut record = sample_record();
    record.unknown.insert(
        "x_future".to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical uint 1"),
    );
    encode(&record).expect("a non-colliding unknown key must encode");
}
