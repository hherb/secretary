//! Helpers extracted from `manifest_uniqueness_kat.rs` (#612) so the
//! entry file -- which holds the replay `#[test]` -- stays below the
//! project's 500-LOC guideline. The same split
//! `manifest_canonicality_kat_helpers/` made for the sibling corpus.
//!
//! The split is by role, not by size: [`cases`] is the corpus TABLE (what
//! §4.2 requires of both directions), [`build`] turns a table row into
//! manifest bytes, [`surgery`] is the `ciborium` body editing `build`
//! relies on, and [`generate`] is the by-hand regeneration test. See the
//! entry file's module doc for what the corpus means.

use std::path::PathBuf;

pub mod build;
pub mod cases;
pub mod generate;
pub mod surgery;

/// Path to the committed fixture, resolved from `CARGO_MANIFEST_DIR` so
/// it does not depend on the process working directory.
pub fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/manifest_uniqueness_kat.json")
}
