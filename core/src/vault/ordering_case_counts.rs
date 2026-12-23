//! Reads `core/tests/data/ordering_case_counts.json`, the one declaration
//! of how many parity-order cases each target has (#705). Conformance
//! Section RTS check 5 reads it for its Python rows; each Rust twin site
//! asserts its `ORDER_TWINS` table against it, so a case deleted on either
//! side reds. Shared with `core/tests/vault.rs` through `#[path]`, so it
//! names nothing under `crate::`.

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/ordering_case_counts.json"
);

/// The fixture's case count for `target`; panics if it has none.
pub(crate) fn ordering_case_count(target: &str) -> usize {
    let raw = std::fs::read_to_string(PATH).unwrap_or_else(|e| panic!("read {PATH}: {e}"));
    let fixture: serde_json::Value =
        serde_json::from_str(&raw).expect("ordering_case_counts.json parses");
    let count = fixture["counts"][target]
        .as_u64()
        .unwrap_or_else(|| panic!("ordering_case_counts.json has no integer count for {target:?}"));
    usize::try_from(count).expect("a case count fits usize")
}
