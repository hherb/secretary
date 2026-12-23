//! The `MissingField` sweep over every nested parser's required keys, and
//! its mirror for `TrashEntry`'s two optional keys. Moved verbatim out of
//! `entries/tests.rs` (#813); the fixture builders are the parent module's.

use super::*;

/// Every §4.2-required key of every nested map, dropped one at a time, must
/// be named by the resulting [`ManifestError::MissingField`].
///
/// **The `set` half of this property was swept; the `require` half was not.**
/// #589 made both a shared implementation, and `decode/tests/rejection.rs`'s
/// top-level sweep records the consequence for `set`: once the arms share one
/// `Once::set`, the `KEY_*` constant each arm passes is the only per-arm
/// thing left, and nothing but a sweep can pin it. That argument holds
/// verbatim for `Once::require`, and until this test there was exactly ONE
/// assertion on a manifest `MissingField` name in the whole tree
/// (`decode/tests/rejection.rs::rejects_missing_required_field_vault_uuid`,
/// covering `vault_uuid`) against 26 `require` call sites.
///
/// `parse_block_entry` in particular ends in an eight-line struct literal of
/// `x.require(KEY_X)?` calls — the canonical copy-paste site. A wrong
/// constant there still *rejects* the manifest, so this is a diagnostic
/// contract rather than an acceptance one; that diagnostic is a
/// `&'static str` which crosses the FFI, and this repo already treats "which
/// field gets named" as behaviour worth pinning cross-language (#597/#605).
///
/// The key lists are DERIVED from the fixture builders, not hardcoded, so a
/// key added to a builder is swept automatically. The per-parser counts are
/// asserted because that is the half derivation cannot check: they sum to 17,
/// which with `decode/tests/rejection.rs`'s nine top-level keys is all 26
/// `require` sites.
#[test]
fn every_nested_parser_names_the_required_key_it_is_missing() {
    /// The two §4.2 keys of a `trash` entry that are genuinely optional.
    /// They take `Once::into_option`, not `Once::require`, and are asserted
    /// separately below — dropping one must still *parse*.
    const TRASH_OPTIONAL: [&str; 2] = [KEY_FINGERPRINT, KEY_PURGED_AT_MS];

    macro_rules! assert_missing_names_it {
        ($parsed:expr, $dropped:expr, $what:literal) => {
            match $parsed {
                Err(ManifestError::MissingField { field }) => assert_eq!(
                    field, $dropped,
                    "{} must name the required key that was dropped",
                    $what
                ),
                other => panic!(
                    "{}: dropping {} must report MissingField, got {}",
                    $what,
                    $dropped,
                    unexpected(&other)
                ),
            }
        };
    }

    let mut swept = 0usize;

    for (k, _) in vector_clock_entry_base_entries() {
        let dropped = text_key(&k);
        let v = Value::Map(without_key(vector_clock_entry_base_entries(), &dropped));
        assert_missing_names_it!(parse_vector_clock_entry(&v), dropped, "vector_clock entry");
        swept += 1;
    }
    assert_eq!(swept, 2, "vector_clock entries have two required keys");

    let mut kdf_swept = 0usize;
    for (k, _) in kdf_params_base_entries() {
        let dropped = text_key(&k);
        let v = Value::Map(without_key(kdf_params_base_entries(), &dropped));
        assert_missing_names_it!(parse_kdf_params(&v), dropped, "kdf_params");
        kdf_swept += 1;
    }
    assert_eq!(kdf_swept, 4, "kdf_params has four required keys");
    swept += kdf_swept;

    let mut block_swept = 0usize;
    for (k, _) in block_entry_base_entries() {
        let dropped = text_key(&k);
        let v = Value::Map(without_key(block_entry_base_entries(), &dropped));
        assert_missing_names_it!(parse_block_entry(&v), dropped, "block entry");
        block_swept += 1;
    }
    assert_eq!(block_swept, 8, "block entries have eight required keys");
    swept += block_swept;

    let mut trash_swept = 0usize;
    for (k, _) in trash_entry_base_entries() {
        let dropped = text_key(&k);
        if TRASH_OPTIONAL.contains(&dropped.as_str()) {
            continue;
        }
        let v = Value::Map(without_key(trash_entry_base_entries(), &dropped));
        assert_missing_names_it!(parse_trash_entry(&v), dropped, "trash entry");
        trash_swept += 1;
    }
    assert_eq!(
        trash_swept, 3,
        "trash entries have three required keys and two optional ones"
    );
    swept += trash_swept;

    assert_eq!(
        swept, 17,
        "the four nested parsers hold 17 of the decoder's 26 `require` sites; \
         the other nine are the top level's, swept in `decode/tests/rejection.rs`"
    );
}

/// The mirror of the sweep above: `TrashEntry`'s two optional §4.2 keys must
/// NOT be required.
///
/// This is what pins that they take [`Once::into_option`] rather than
/// [`Once::require`]. The two accessors are not interchangeable by accident —
/// swapping one for the other is a type error against `TrashEntry`'s field
/// types — but that is a property of the destination struct, not of `Once`,
/// and it would stop holding the day a spec-required field is declared
/// `Option<T>`. Asserting the observable behaviour costs four lines.
#[test]
fn a_trash_entry_missing_an_optional_key_still_parses() {
    for absent in [KEY_FINGERPRINT, KEY_PURGED_AT_MS] {
        let v = Value::Map(without_key(trash_entry_base_entries(), absent));
        let entry = parse_trash_entry(&v)
            .unwrap_or_else(|e| panic!("{absent} is optional in §4.2, got Err({e:?})"));
        match absent {
            KEY_FINGERPRINT => assert!(
                entry.fingerprint.is_none(),
                "an absent fingerprint must decode to None"
            ),
            KEY_PURGED_AT_MS => assert!(
                entry.purged_at_ms.is_none(),
                "an absent purged_at_ms must decode to None"
            ),
            other => panic!("unexpected optional key {other}"),
        }
    }
}
