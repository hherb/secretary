//! The writer refuses an ambiguous body: an `unknown` key colliding with a
//! known one (#586), and §4.2's repeated-array-value rules (#600).

use super::*;

// ---------------------------------------------------------------------------
// #586 — the encoder can no longer emit an ambiguous body
// ---------------------------------------------------------------------------

/// **The scenario #586 names.** `Manifest::unknown` is a forward-compat bag
/// whose keys are runtime data. Nothing stops one from colliding with a
/// §4.2 known key, and `manifest_to_canonical` pushes both — so before
/// #586 `encode_manifest` produced a body carrying `vault_uuid` twice,
/// which `sign_manifest` would then sign. Two conformant readers could
/// resolve that body differently while both accepting the signature.
///
/// `decode_manifest` never creates this state (an unknown key that matches
/// a known one is parsed as the known one), so the reachable path is a
/// caller building a `Manifest` in memory — which every merge, repair and
/// block-CRUD path does.
#[test]
fn encode_manifest_rejects_an_unknown_key_colliding_with_a_known_one() {
    let mut m = populated_manifest();
    m.unknown.insert(
        KEY_VAULT_UUID.to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical uint 1"),
    );

    match encode_manifest(&m) {
        Err(ManifestError::Canonical(CanonicalError::DuplicateKey { .. })) => {}
        other => panic!(
            "expected a DuplicateKey rejection, got {}",
            match other {
                Ok(_) => "a successfully encoded AMBIGUOUS body".to_string(),
                Err(e) => format!("{e}"),
            }
        ),
    }
}

/// The same collision one level down, inside a `blocks` entry's own
/// forward-compat bag — reached through `CanonicalValue::Array` then
/// `Map`, so it pins both recursion arms on a real manifest rather than a
/// hand-built `CanonicalMap`.
#[test]
fn encode_manifest_rejects_a_colliding_unknown_key_inside_a_block_entry() {
    let mut m = populated_manifest();
    m.blocks[0].unknown.insert(
        KEY_BLOCK_NAME.to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical uint 1"),
    );

    assert!(
        matches!(
            encode_manifest(&m),
            Err(ManifestError::Canonical(
                CanonicalError::DuplicateKey { .. }
            ))
        ),
        "a block entry's unknown bag must be walked too"
    );
}

/// The control: a NON-colliding unknown key at both levels must still
/// encode and round-trip. Without this the two tests above would pass
/// against an encoder that rejected every unknown key.
#[test]
fn encode_manifest_still_accepts_non_colliding_unknown_keys() {
    let mut m = populated_manifest();
    m.unknown.insert(
        "x_future_top".to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical uint 1"),
    );
    m.blocks[0].unknown.insert(
        "x_future_block".to_string(),
        UnknownValue::from_canonical_cbor(&[0x02]).expect("canonical uint 2"),
    );

    let bytes = encode_manifest(&m).expect("non-colliding unknown keys must encode");
    let decoded = decode_manifest(bytes.expose()).expect("and must decode");
    assert!(decoded.unknown.contains_key("x_future_top"));
    assert!(decoded
        .blocks
        .iter()
        .any(|b| b.unknown.contains_key("x_future_block")));
}

// ---- §4.2 repeated-array-value rules, WRITER side (#600) -------------
//
// `docs/vault-format.md` §4.2: "Repeated values are forbidden in four of
// the five; writers MUST NOT emit them and readers MUST reject them."
// `decode_manifest` has enforced the reader half since v1; the writer
// half was unenforced until #600, so `encode_manifest` could produce —
// and `sign_manifest` sign — a body this codebase's own decoder refuses
// to open. Availability, not confidentiality: the manifest is
// owner-signed, so the producer is a caller in this process. But for a
// format frozen for decades with a clean-room mandate, an encoder that
// emits a signed document its own decoder rejects is a real defect.
//
// Each rejecting test below asserts the specific variant, not merely
// `is_err()`: the four rules share one code path, so a test satisfied by
// any error would stay green if the wrong rule fired.

#[test]
fn encode_manifest_rejects_a_duplicate_block_uuid() {
    let mut m = populated_manifest();
    m.blocks[1].block_uuid = m.blocks[0].block_uuid;

    let err = expect_rejected(encode_manifest(&m), "duplicate block_uuid");
    assert!(
        matches!(err, ManifestError::EncodeDuplicateBlockUuid { index: 1 }),
        "expected EncodeDuplicateBlockUuid, got {err:?}"
    );
}

#[test]
fn encode_manifest_rejects_a_duplicate_trash_block_uuid() {
    let mut m = populated_manifest();
    let dup = m.trash[0].clone();
    m.trash.push(dup);

    let err = expect_rejected(encode_manifest(&m), "duplicate trash block_uuid");
    assert!(
        matches!(err, ManifestError::EncodeDuplicateTrashUuid { index: 1 }),
        "expected EncodeDuplicateTrashUuid, got {err:?}"
    );
}

#[test]
fn encode_manifest_rejects_a_duplicate_vector_clock_device_uuid() {
    let mut m = populated_manifest();
    m.vector_clock[1].device_uuid = m.vector_clock[0].device_uuid;

    let err = expect_rejected(encode_manifest(&m), "duplicate vector_clock device_uuid");
    assert!(
        matches!(
            err,
            ManifestError::EncodeVectorClockDuplicateDevice { block_index: None }
        ),
        "expected EncodeVectorClockDuplicateDevice, got {err:?}"
    );
}

#[test]
fn encode_manifest_rejects_a_duplicate_device_uuid_in_a_non_first_block_summary() {
    // Planted in `blocks[1]`: §4.2 constrains "**each** block's" summary,
    // so a walk that stops after the first block passes a `blocks[0]`
    // fixture and diverges from the decoder on this one.
    let mut m = populated_manifest();
    let first = m.blocks[1].vector_clock_summary[0].device_uuid;
    m.blocks[1].vector_clock_summary[1].device_uuid = first;

    let err = expect_rejected(encode_manifest(&m), "duplicate summary device_uuid");
    assert!(
        matches!(
            err,
            ManifestError::EncodeVectorClockDuplicateDevice {
                block_index: Some(1)
            }
        ),
        "expected EncodeVectorClockDuplicateDevice, got {err:?}"
    );
}

/// §4.2's ONE exception, on the writer side (#600).
///
/// A repeated `contact_uuid` denotes no additional grant, so it is
/// accepted and round-trips — the read side has always accepted it
/// (`accepts_duplicate_contact_uuid_in_recipients`) and the writer must
/// not narrow that. This is the control that stops the four rejections
/// above from being satisfied by an encoder that refuses any repeat
/// anywhere, and the test that reds if someone "tidies up" the
/// asymmetry.
#[test]
fn encode_manifest_accepts_a_duplicate_contact_uuid_in_recipients() {
    let mut m = populated_manifest();
    m.blocks[1].recipients[1] = m.blocks[1].recipients[0];

    let bytes = encode_manifest(&m).expect("a repeated contact_uuid is §4.2's exception");
    let decoded = decode_manifest(bytes.expose()).expect("and the reader accepts it too");
    assert_eq!(
        decoded
            .blocks
            .iter()
            .find(|b| b.block_uuid == m.blocks[1].block_uuid)
            .expect("the mutated block")
            .recipients
            .len(),
        2,
        "the repeat must round-trip, not be silently deduplicated"
    );
}
