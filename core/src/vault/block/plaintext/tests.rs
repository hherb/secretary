//! Plaintext encode tests: the #547 round-trip oracle, the #558/#565
//! wrapped-bytes check and the #586 duplicate-key pair.

use ciborium::Value;

use crate::vault::block::*;
use crate::vault::record::{self, Record, UnknownValue};

// `classify_de` has no production caller left in `plaintext.rs` after
// #561 routed `decode_plaintext` through
// `crate::cbor::from_secret_reader`, which classifies internally. It
// still has real production callers elsewhere in the crate (not
// enumerated here, since a cached caller list goes stale — read the
// callers directly rather than trusting a list). The production
// `use crate::cbor::{...}` there deliberately no longer names it, so a
// plain `cargo build --release --workspace` (no `#[cfg(test)]` code
// compiled) does not warn `unused_imports`. Test code still needs it: the
// two pre-#547-Task-5
// oracle helpers below call it directly. Mirrors the identical
// `encode_canonical_map` treatment just below and `record.rs`'s
// `#547` Task 4 comment.
use crate::cbor::classify_de;
// `encode_canonical_map` has no production caller left in `plaintext.rs`
// after #547 Task 5, but still has real production callers elsewhere
// in the crate (not enumerated here, for the same reason — read the
// callers directly rather than trusting a list), which is why it stays `pub`
// on `crate::vault::canonical` rather than being deleted. The
// production `use crate::vault::canonical::{...}` there deliberately no
// longer names it, so a plain `cargo build --release --workspace` (no
// `#[cfg(test)]` code compiled) does not warn `unused_imports`. Test
// code still needs it: it is the last step of the retained round-trip
// oracle below. Mirrors `record.rs`'s identical `#547` Task 4 comment.
use crate::vault::canonical::encode_canonical_map;

// ---- #547 differential oracle: the pre-Task-5 round-trip path --------
//
// A verbatim copy of the pre-#547-Task-5 production trio
// (`plaintext_to_entries` + `records_to_value` + `unknown_to_value`,
// finished off by the same `encode_canonical_map` call
// `encode_plaintext` used to make), deliberately kept `#[cfg(test)]`
// rather than deleted. It is the byte-identity oracle for
// `block_encode_matches_the_round_trip_path_byte_for_byte` below,
// proving the inline rewrite changed no bytes. Do not delete this as
// dead code, and do not "clean it up" toward the new implementation —
// an oracle that has drifted toward what it is supposed to be checking
// proves nothing. (Reviewer note: diff this block against
// `git show b5208d9b:core/src/vault/block.rs`'s `plaintext_to_entries`
// / `records_to_value` / `unknown_to_value` / `encode_plaintext` to
// confirm it has not drifted. That diff is NOT expected to be empty as
// of the cbor-residue-closeout follow-up slice: `record::encode`'s
// return type changed from `Vec<u8>` to `SecretBytes` (#558, #565),
// which forces `records_to_value_for_test` below to read
// `bytes.expose()` where `b5208d9b` had `bytes.as_slice()`. That is a
// type-forced adaptation to keep this oracle compiling, not a drift in
// what it checks — the byte-identity claim it exists to pin is
// unchanged. `unknown_to_value_for_test`'s `bytes.as_slice()` is
// untouched: `UnknownValue::to_canonical_cbor` still returns a bare
// `Vec<u8>`.)

/// A verbatim copy of the pre-#547-Task-5 `records_to_value`. See the
/// note above.
fn records_to_value_for_test(records: &[Record]) -> Result<Value, BlockError> {
    let mut items: Vec<Value> = Vec::with_capacity(records.len());
    for r in records {
        let bytes = record::encode(r)?;
        let val: Value = ciborium::de::from_reader(bytes.expose())
            .map_err(|e| BlockError::CborDecode(classify_de(&e)))?;
        items.push(val);
    }
    Ok(Value::Array(items))
}

/// A verbatim copy of the pre-#547-Task-5 `unknown_to_value`. See the
/// note above.
fn unknown_to_value_for_test(u: &UnknownValue) -> Result<Value, BlockError> {
    let bytes = u.to_canonical_cbor()?;
    let val: Value = ciborium::de::from_reader(bytes.as_slice())
        .map_err(|e| BlockError::CborDecode(classify_de(&e)))?;
    Ok(val)
}

/// A verbatim copy of the pre-#547-Task-5 `plaintext_to_entries`. See
/// the note above.
fn plaintext_to_entries_for_test(
    plaintext: &BlockPlaintext,
) -> Result<Vec<(Value, Value)>, BlockError> {
    let mut entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_BLOCK_VERSION.into()),
            Value::Integer(u64::from(plaintext.block_version).into()),
        ),
        (
            Value::Text(KEY_BLOCK_UUID.into()),
            Value::Bytes(plaintext.block_uuid.to_vec()),
        ),
        (
            Value::Text(KEY_BLOCK_NAME.into()),
            Value::Text(plaintext.block_name.clone()),
        ),
        (
            Value::Text(KEY_SCHEMA_VERSION.into()),
            Value::Integer(u64::from(plaintext.schema_version).into()),
        ),
        (
            Value::Text(KEY_RECORDS.into()),
            records_to_value_for_test(&plaintext.records)?,
        ),
    ];

    for (k, v) in &plaintext.unknown {
        entries.push((Value::Text(k.clone()), unknown_to_value_for_test(v)?));
    }

    Ok(entries)
}

/// A verbatim copy of the pre-#547-Task-5 `encode_plaintext` body. See
/// the note above.
fn encode_plaintext_via_round_trip_for_test(
    plaintext: &BlockPlaintext,
) -> Result<Vec<u8>, BlockError> {
    let entries = plaintext_to_entries_for_test(plaintext)?;
    Ok(encode_canonical_map(&entries)?)
}

/// A minimal well-formed [`UnknownValue`]: a canonical-CBOR byte
/// string of `len` random bytes. `UnknownValue`'s wrapped field is
/// private (by design — see its own doc), so construction goes
/// through the public [`UnknownValue::from_canonical_cbor`] parser,
/// same as production `value_to_unknown` does.
fn random_unknown_value_for_test(rng: &mut impl rand_core::RngCore, len: usize) -> UnknownValue {
    let mut bytes = vec![0u8; len];
    rng.fill_bytes(&mut bytes);
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Bytes(bytes), &mut buf)
        .expect("ciborium encode of bytes item");
    UnknownValue::from_canonical_cbor(&buf).expect("well-formed unknown value")
}

/// A record with an EMPTY `fields` map — the inner empty-container
/// edge case `block_encode_matches_the_round_trip_path_byte_for_byte`
/// exists to catch (alongside `n == 0` records at the block level; see
/// that test's own doc). `record::random_record` (below) always
/// populates several fields — record.rs's own differential test has no
/// need for an empty-fields mode, and adding one there only to serve
/// this one block-level edge case would be scope creep on that
/// module's fixture. This is deliberately NOT a second general-purpose
/// record generator (that was review finding E2, fix round 1): it
/// builds only the one degenerate state `random_record` doesn't cover,
/// nothing else.
fn random_record_with_empty_fields_for_test(rng: &mut impl rand_core::RngCore) -> Record {
    let mut record_uuid = [0u8; RECORD_UUID_LEN];
    rng.fill_bytes(&mut record_uuid);
    Record {
        record_uuid,
        record_type: "login".to_string(),
        fields: BTreeMap::new(),
        tags: Vec::new(),
        created_at_ms: rng.next_u64() >> 16,
        last_mod_ms: rng.next_u64() >> 16,
        tombstone: false,
        tombstoned_at_ms: 0,
        unknown: BTreeMap::new(),
    }
}

/// Build a [`BlockPlaintext`] with `n` records plus three block-level
/// forward-compat unknowns: `"ab"` (2 bytes / 2 chars) paired with
/// `"\u{65e5}"` (日, 3 bytes / 1 char — pins byte-length-vs-char-count
/// key sorting, exactly `record.rs`'s own `random_record` pairing
/// rationale) and a 24-byte key (crosses the CBOR text-head 23→24
/// boundary).
///
/// The FIRST record (when `n >= 1`) has an empty `fields` map (see
/// [`random_record_with_empty_fields_for_test`]); every other record
/// comes from `record::random_record` — the SAME generator
/// `record.rs`'s own differential test uses, re-exported `pub(crate)`
/// for exactly this reuse (#547 Task 5 fix round 1, review finding
/// E2).
///
/// **The byte-vs-char pin belongs at THIS (block) level, not only at
/// the record level `random_record` already provides — and an earlier
/// draft of this fixture got that wrong.** This differential test
/// compares `plaintext_to_canonical` (production) against
/// `plaintext_to_entries_for_test` (the retained oracle). For a
/// RECORD's own fields, both sides route through the identical
/// `record_to_canonical` → `CanonicalMap::serialize` — the oracle's
/// `records_to_value_for_test` calls `record::encode`, which is
/// exactly that call (Task 4) — so a `CanonicalMap::serialize`
/// comparator regression affects both sides identically and produces
/// NO divergence at the record level, no matter how adversarial
/// `random_record`'s field names are; verified by execution at the time
/// — the SAME mutation fails `record.rs`'s own differential test, which
/// compares `CanonicalMap::serialize` against the independently
/// implemented `canonical_sort_entries`, but does not fail this one
/// without the change below. (That evidence was cited as
/// `task-5-report.md`'s fix-round-1 section until the #560 review; the
/// per-task SDD reports are under a gitignored `.superpowers/` and not
/// in the repo, so the conclusion is stated here instead of pointed
/// at. Unlike the records-ORDER mutation on
/// `block_encode_matches_the_round_trip_path_byte_for_byte` below, this
/// one was NOT re-run in that review — it is reported as the
/// point-in-time finding it is.) At the BLOCK level the two paths
/// genuinely diverge: the oracle sorts unknowns via
/// `encode_canonical_map`'s own inline key sort (this said
/// `canonical_sort_entries` until the #584 review — a function this
/// file never calls, and one `encode_canonical_map` does not call
/// either), production via `CanonicalMap::serialize`
/// — DIFFERENT implementations — so a multi-byte block-level unknown
/// key is what actually exercises this test's ability to catch a
/// comparator regression; a purely-ASCII block-level key set (this
/// fixture's first draft) cannot, because byte length equals char
/// count for every ASCII string.
fn random_block_plaintext(rng: &mut impl rand_core::RngCore, n: usize) -> BlockPlaintext {
    let mut block_uuid = [0u8; BLOCK_UUID_LEN];
    rng.fill_bytes(&mut block_uuid);

    let records = (0..n)
        .map(|i| {
            if i == 0 {
                random_record_with_empty_fields_for_test(rng)
            } else {
                let tags_present = i % 2 == 0;
                let tombstone_state = match i % 3 {
                    0 => record::TombstoneState::Live,
                    1 => record::TombstoneState::Resurrected,
                    _ => record::TombstoneState::Tombstoned,
                };
                record::random_record(rng, tags_present, tombstone_state)
            }
        })
        .collect();

    let mut unknown = BTreeMap::new();
    unknown.insert("ab".to_string(), random_unknown_value_for_test(rng, 4));
    unknown.insert(
        "\u{65e5}".to_string(),
        random_unknown_value_for_test(rng, 4),
    );
    unknown.insert("r".repeat(24), random_unknown_value_for_test(rng, 6));

    BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name: format!("block-{:016x}", rng.next_u64()),
        schema_version: 1,
        records,
        unknown,
    }
}

/// #547 copy 5 (and 6): `records_to_value` encoded each record to
/// plaintext bytes and re-parsed them into a fresh `Value` tree. Both
/// are gone; the bytes must not be.
///
/// Differential against the round-trip path
/// (`encode_plaintext_via_round_trip_for_test`, kept `#[cfg(test)]` as
/// the oracle for exactly this comparison). Runs over four adversarial
/// shapes rather than one: `n=0` records (an empty records array —
/// the shape most likely to hide a definite-length CBOR header bug),
/// `n=1` where that one record itself has ZERO fields (an empty
/// INNER map — a second, independent empty-container edge case), and
/// two multi-record blocks (`n=2`, `n=3`) so the records array's
/// ORDER is actually exercised. That last part is load-bearing and was
/// re-verified by execution in the #560 review: adding `.rev()` to
/// `plaintext_to_canonical`'s records-array `.map(..).collect()` — i.e.
/// emitting the records backwards — makes exactly this test FAIL. The
/// `n=0` and `n=1` cases cannot see that mutation; the multi-record
/// cases are what catch it.
///
/// (That evidence used to be cited as "the mutation check recorded in
/// `task-5-report.md`". The per-task SDD reports live under a gitignored
/// `.superpowers/` and are not in the repo, so the pointer could not be
/// followed — it is re-run and inlined here instead.)
#[test]
fn block_encode_matches_the_round_trip_path_byte_for_byte() {
    let mut rng = rand_core::OsRng;

    for n in [0usize, 1, 2, 3] {
        let plaintext = random_block_plaintext(&mut rng, n);

        let direct = encode_plaintext(&plaintext).expect("encode");
        let via_round_trip =
            encode_plaintext_via_round_trip_for_test(&plaintext).expect("round-trip encode");

        assert_eq!(
            direct.expose(),
            via_round_trip.as_slice(),
            "inlining records changed the block bytes — the on-disk \
             format moved (n={n})"
        );
    }
}

/// `encode_plaintext` returns a `SecretBytes`, not a `Vec<u8>`, so the
/// wrap at the AEAD call site cannot be deleted without a compile error
/// (#558) and `decode_plaintext`'s `re_encoded` buffer is wrapped by
/// construction (#565). This test pins the OBSERVABLE half — that the
/// bytes are unchanged BY THE ROUND-TRIP (encode, decode, re-encode,
/// compare) and that encoding stays deterministic; the type itself is
/// pinned by the compiler. There is no frozen byte anchor here —
/// byte-identity against the pre-#558/#565 encoding is what
/// `golden_vault_001_pinned` covers, not this test.
#[test]
fn encode_plaintext_returns_wrapped_bytes_identical_to_the_canonical_form() {
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    let mut rng = ChaCha20Rng::from_seed([31u8; 32]);
    let plaintext = random_block_plaintext(&mut rng, 2);
    let wrapped = encode_plaintext(&plaintext).expect("encode");
    let decoded = decode_plaintext(wrapped.expose()).expect("round-trip");
    assert_eq!(decoded.block_uuid, plaintext.block_uuid);
    assert_eq!(
        wrapped.expose(),
        encode_plaintext(&decoded).expect("re-encode").expose(),
        "encoding must be deterministic and unchanged by the wrapper"
    );
}

/// **The end-to-end half of #586 on the BLOCK path.** Same reasoning as
/// the record twin: `to_canonical_vec` is shared by four encoders, and a
/// check only the manifest exercises is one three callers trust on
/// someone else's evidence. `BlockPlaintext::unknown` is a
/// forward-compat bag whose keys are runtime data, so one colliding with
/// a known key is reachable by any caller building a block in memory.
#[test]
fn block_encode_rejects_an_unknown_key_colliding_with_a_known_one() {
    let mut rng = rand_core::OsRng;
    let mut plaintext = random_block_plaintext(&mut rng, 1);
    plaintext.unknown.insert(
        KEY_BLOCK_NAME.to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical uint 1"),
    );

    match encode_plaintext(&plaintext) {
        Err(BlockError::CanonicalDuplicateKey { .. }) => {}
        other => panic!(
            "expected CanonicalDuplicateKey, got {}",
            match other {
                Ok(_) => "a successfully encoded AMBIGUOUS body".to_string(),
                Err(e) => format!("{e}"),
            }
        ),
    }
}

/// The control: the same fixture, whose `unknown` bag already carries
/// three non-colliding runtime keys, must still encode.
#[test]
fn block_encode_still_accepts_non_colliding_unknown_keys() {
    let mut rng = rand_core::OsRng;
    let plaintext = random_block_plaintext(&mut rng, 1);
    encode_plaintext(&plaintext).expect("non-colliding unknown keys must encode");
}

mod decode;
mod well_formed;
