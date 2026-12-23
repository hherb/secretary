//! #573: a repeated key WITHIN one nested entry's own map, and #589's
//! ordering guarantee that the repeat outranks a malformed second copy.
//! Moved verbatim out of `entries/tests.rs` (#813); the fixture builders
//! are the parent module's.

use super::*;

/// #573: every nested manifest map rejects a repeated key. The top level
/// has done this since #568; these four had no check at all and silently
/// last-won.
///
/// `field` names the SPECIFIC repeated key, not the container — a
/// compile-time `KEY_*` constant either way, so the #474 data-free
/// guarantee is unchanged.
#[test]
fn vector_clock_entry_rejects_every_duplicate_key() {
    for repeated in [KEY_DEVICE_UUID, KEY_COUNTER] {
        let v = vector_clock_entry_value_with_duplicate(repeated);
        let expected_index = last_index_of(&v);
        match parse_vector_clock_entry(&v) {
            Err(ManifestError::DuplicateKey { field, index }) => {
                assert_eq!(
                    field, repeated,
                    "DuplicateKey must name the key that was actually repeated"
                );
                assert_eq!(
                    index, expected_index,
                    "DuplicateKey must report the ordinal of the repeat"
                );
            }
            other => panic!(
                "expected DuplicateKey for {repeated}, got {}",
                unexpected(&other)
            ),
        }
    }
}

/// Same property as above, for `parse_kdf_params`'s fixed four-key shape.
#[test]
fn kdf_params_rejects_every_duplicate_key() {
    for repeated in [KEY_MEMORY_KIB, KEY_ITERATIONS, KEY_PARALLELISM, KEY_SALT] {
        let v = kdf_params_value_with_duplicate(repeated);
        let expected_index = last_index_of(&v);
        match parse_kdf_params(&v) {
            Err(ManifestError::DuplicateKey { field, index }) => {
                assert_eq!(
                    field, repeated,
                    "DuplicateKey must name the key that was actually repeated"
                );
                assert_eq!(
                    index, expected_index,
                    "DuplicateKey must report the ordinal of the repeat"
                );
            }
            other => panic!(
                "expected DuplicateKey for {repeated}, got {}",
                unexpected(&other)
            ),
        }
    }
}

/// Same property, for `parse_block_entry`'s eight known keys.
#[test]
fn block_entry_rejects_every_duplicate_key() {
    for repeated in [
        KEY_BLOCK_UUID,
        KEY_BLOCK_NAME,
        KEY_FINGERPRINT,
        KEY_RECIPIENTS,
        KEY_VECTOR_CLOCK_SUMMARY,
        KEY_SUITE_ID,
        KEY_CREATED_AT_MS,
        KEY_LAST_MOD_MS,
    ] {
        let v = block_entry_value_with_duplicate(repeated);
        let expected_index = last_index_of(&v);
        match parse_block_entry(&v) {
            Err(ManifestError::DuplicateKey { field, index }) => {
                assert_eq!(
                    field, repeated,
                    "DuplicateKey must name the key that was actually repeated"
                );
                assert_eq!(
                    index, expected_index,
                    "DuplicateKey must report the ordinal of the repeat"
                );
            }
            other => panic!(
                "expected DuplicateKey for {repeated}, got {}",
                unexpected(&other)
            ),
        }
    }
}

/// Same property, for `parse_trash_entry`'s five known keys.
#[test]
fn trash_entry_rejects_every_duplicate_key() {
    for repeated in [
        KEY_BLOCK_UUID,
        KEY_TOMBSTONED_AT_MS,
        KEY_TOMBSTONED_BY,
        KEY_FINGERPRINT,
        KEY_PURGED_AT_MS,
    ] {
        let v = trash_entry_value_with_duplicate(repeated);
        let expected_index = last_index_of(&v);
        match parse_trash_entry(&v) {
            Err(ManifestError::DuplicateKey { field, index }) => {
                assert_eq!(
                    field, repeated,
                    "DuplicateKey must name the key that was actually repeated"
                );
                assert_eq!(
                    index, expected_index,
                    "DuplicateKey must report the ordinal of the repeat"
                );
            }
            other => panic!(
                "expected DuplicateKey for {repeated}, got {}",
                unexpected(&other)
            ),
        }
    }
}

/// A repeated forward-compat UNKNOWN key must be rejected with the
/// literal "<unknown>". The repeated key's own text is
/// attacker-influenced content from inside the encrypted manifest and
/// must never reach an error payload (#474).
#[test]
fn block_entry_rejects_duplicate_unknown_key_without_naming_it() {
    let v = block_entry_value_with_duplicate_unknown("v2_extension_field");
    let expected_index = last_index_of(&v);
    let err = expect_rejected(parse_block_entry(&v), "must reject");
    match &err {
        ManifestError::DuplicateKey { field, index } => {
            assert_eq!(*field, "<unknown>");
            assert_eq!(
                *index, expected_index,
                "the ordinal is data-free and must still be the repeat's own"
            );
        }
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
    assert!(
        !format!("{err}").contains("v2_extension_field"),
        "the repeated key's text must never reach the error payload"
    );
}

/// Same property, for `parse_trash_entry`'s unknown bag.
#[test]
fn trash_entry_rejects_duplicate_unknown_key_without_naming_it() {
    let v = trash_entry_value_with_duplicate_unknown("v3_extension_field");
    let expected_index = last_index_of(&v);
    let err = expect_rejected(parse_trash_entry(&v), "must reject");
    match &err {
        ManifestError::DuplicateKey { field, index } => {
            assert_eq!(*field, "<unknown>");
            assert_eq!(
                *index, expected_index,
                "the ordinal is data-free and must still be the repeat's own"
            );
        }
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
    assert!(
        !format!("{err}").contains("v3_extension_field"),
        "the repeated key's text must never reach the error payload"
    );
}

/// A duplicate key is reported even when the second copy is MALFORMED.
///
/// Every fixture above repeats a well-typed pair, so none of them can see
/// the ordering this test pins: the vacancy check runs *before* the second
/// copy is parsed. That ordering was an accident of how the guards were
/// hand-written (`if slot.is_some() { .. }` preceding
/// `slot = Some(take_*(..)?)`), and #589's slot type preserves it
/// deliberately — [`Once::set`] takes a closure precisely so the fill
/// cannot run once the slot is known to be occupied.
///
/// Without this test an eager `set(field, index, take_u64(v, KEY)?)` would
/// flip these four rejections from `DuplicateKey` to `WrongType`, changing
/// what a v1-frozen decoder reports for a real input class, with the whole
/// suite green.
///
/// One case per nested parser, each repeating a key whose second copy is a
/// text string where the spec requires bytes or an integer.
#[test]
fn a_duplicate_key_outranks_a_malformed_second_copy() {
    /// A `Value::Text` is the wrong CBOR type for every key exercised
    /// below, so reaching the fill at all yields `WrongType`.
    fn malformed() -> Value {
        Value::Text("not the type this key requires".into())
    }

    /// The first two entries of `base`, plus a third repeating `repeated`
    /// with a malformed value.
    ///
    /// Truncating to two keys first is what fixes the repeat's ordinal at
    /// **2** for every parser, whatever its map's real width — so the
    /// `index` assertion below is one constant rather than four.
    fn with_malformed_repeat(base: Vec<(Value, Value)>, repeated: &'static str) -> Value {
        let mut entries: Vec<(Value, Value)> = base.into_iter().take(2).collect();
        assert!(
            entries
                .iter()
                .any(|(k, _)| matches!(k, Value::Text(s) if s == repeated)),
            "{repeated} must be among the first two keys, or the third entry \
             is not a REPEAT and this test proves nothing"
        );
        entries.push((Value::Text(repeated.into()), malformed()));
        Value::Map(entries)
    }

    // Arguments are (the parse call, the repeated key, the parser's name).
    // The parsers have different return types, so each runs its own match
    // rather than sharing a loop over boxed closures.
    macro_rules! assert_duplicate_wins {
        ($parsed:expr, $repeated:expr, $what:literal) => {
            match $parsed {
                Err(ManifestError::DuplicateKey { field, index }) => {
                    assert_eq!(field, $repeated, "{} must name the repeated key", $what);
                    assert_eq!(index, 2, "{} must report the ordinal of the repeat", $what);
                }
                other => panic!(
                    "{}: a duplicate key must outrank the malformed second copy, got {}",
                    $what,
                    unexpected(&other)
                ),
            }
        };
    }

    assert_duplicate_wins!(
        parse_vector_clock_entry(&with_malformed_repeat(
            vector_clock_entry_base_entries(),
            KEY_COUNTER
        )),
        KEY_COUNTER,
        "vector_clock entry"
    );
    assert_duplicate_wins!(
        parse_kdf_params(&with_malformed_repeat(
            kdf_params_base_entries(),
            KEY_MEMORY_KIB
        )),
        KEY_MEMORY_KIB,
        "kdf_params"
    );
    assert_duplicate_wins!(
        parse_block_entry(&with_malformed_repeat(
            block_entry_base_entries(),
            KEY_BLOCK_UUID
        )),
        KEY_BLOCK_UUID,
        "block entry"
    );
    assert_duplicate_wins!(
        parse_trash_entry(&with_malformed_repeat(
            trash_entry_base_entries(),
            KEY_BLOCK_UUID
        )),
        KEY_BLOCK_UUID,
        "trash entry"
    );
}
