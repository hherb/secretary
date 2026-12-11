//! Unit tests for the manifest canonical-CBOR decode path (§4.2).
//!
//! Moved verbatim out of the pre-split `manifest/tests.rs` (#564); shared
//! fixtures live in [`crate::vault::manifest::test_support`].
//!
//! Negatives that fire inside a per-array parser live in
//! [`entries`](super::entries)'s own `tests`; ones that fire inside a
//! typed-extract helper live in [`extract`](super::extract)'s.
//!
//! Split by role out of one 1408-line `tests.rs` (#686), each child
//! glob-importing the shared imports below: `wipe` (#547 wipe counts),
//! `rejection` (negative paths, #589 duplicate/missing keys),
//! `canonicality` (#572/#590 re-encode check), `shapes` (per-shape
//! rejection, array sort disciplines, `unknown` subtrees), `well_formed`
//! (#666 precondition).

use crate::vault::canonical::{
    encode_canonical_map, encode_map_allowing_duplicates, CanonicalError,
};
use crate::vault::manifest::encode::encode_manifest;
// `KEY_DEVICE_UUID` / `KEY_COUNTER` are NOT re-exported by
// `decode::mod`'s own `use super::{..}` list (the top-level parser never
// names them — `entries.rs` does), so `use super::*` below does not reach
// them and they are imported explicitly here.
use crate::vault::manifest::test_support::{
    build_manifest_map_with_overrides, dummy_kdf_params_value, minimal_manifest,
    parse_to_value_map, populated_manifest, unexpected, UNKNOWN_MAP_NONCANONICAL,
    UNKNOWN_MAP_NONCANONICAL_BLOCK, UNKNOWN_MAP_NONCANONICAL_TRASH,
};
use crate::vault::manifest::{
    NonCanonicalCause, KEY_COUNTER, KEY_DEVICE_UUID, KEY_RECIPIENTS, KEY_VECTOR_CLOCK_SUMMARY,
};

use super::*;

// `UnknownValue` used to reach this module through `use super::*`, because the
// parser above declared its `unknown` bag as a bare
// `BTreeMap<String, UnknownValue>`. #589 moved that behind
// `slot::UnknownBag`, so the parent no longer imports it and this module,
// which still builds expected bags by hand, imports it directly.
use crate::vault::record::UnknownValue;

mod canonicality;
mod rejection;
mod shapes;
mod well_formed;
mod wipe;
