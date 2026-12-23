//! `#[cfg(test)]` helpers shared by more than one `vault::*` test module
//! (#483). A helper only one module uses stays in that module's own
//! `test_support`.

use ciborium::Value;

/// Encode a list of `(key, value)` entries as a definite-length CBOR
/// map *without* canonical sorting. Length prefix uses ciborium's
/// shortest-form rules (so the only non-canonical aspect is key
/// order). For maps with up to 23 entries this produces `0xa0 + n`
/// followed by entries in the order given.
pub(crate) fn cbor_map_bytes_unsorted(entries: &[(Value, Value)]) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries.to_vec()), &mut buf)
        .expect("ciborium encode of unsorted map");
    buf
}

/// The number of variants of `$ty`, taken from a pattern list that an
/// exhaustive `match` over `$ty` must accept: write one pattern per variant,
/// `|`-separated, as in `exhaustive_variant_count!(E; E::A | E::B(_) | E::C { .. })`.
///
/// The match and the count are one declaration (#704). A new variant is a
/// compile error until its pattern is added, and adding it raises the count,
/// so a mapping table that leaves the new variant's row out reds its coverage
/// assertion. A hand-written count literal could be bumped (or left alone)
/// without the row, and the assertion passed.
///
/// Each pattern is a `pat_param`, so a top-level `A | B` is two patterns and
/// counts twice. What it cannot see is an entry that covers several variants
/// in one pattern — `_`, a binding, or a parenthesised `(A | B)`; writing one
/// is a deliberate evasion, not a slip.
macro_rules! exhaustive_variant_count {
    ($ty:ty; $($pat:pat_param)|+ $(,)?) => {{
        let _exhaustive = |e: &$ty| match e {
            $($pat => (),)+
        };
        [$(stringify!($pat)),+].len()
    }};
}
pub(crate) use exhaustive_variant_count;

#[cfg(test)]
mod tests {
    #[allow(dead_code)]
    enum ThreeShapes {
        Unit,
        Tuple(u8),
        Struct { field: u8 },
    }

    #[test]
    fn exhaustive_variant_count_counts_one_per_pattern() {
        let n = exhaustive_variant_count!(
            ThreeShapes;
            ThreeShapes::Unit | ThreeShapes::Tuple(_) | ThreeShapes::Struct { .. }
        );
        assert_eq!(n, 3);
    }
}
