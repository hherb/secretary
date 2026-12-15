//! Unit tests for the manifest canonical-CBOR encode path (§4.2).
//!
//! Moved verbatim out of the pre-split `manifest/tests.rs` (#564); shared
//! fixtures live in [`crate::vault::manifest::test_support`].
//!
//! Split by role out of one 620-line `tests.rs` (#630), each child
//! glob-importing the shared imports below: `trash_entry` (#293/#399
//! optional keys), `roundtrip` (determinism, sort on output),
//! `forward_compat` (`unknown` splice, #569 borrow), `uniqueness` (#586
//! colliding keys, #600 repeated array values).

use ciborium::Value;

use crate::vault::canonical::CanonicalError;
use crate::vault::manifest::test_support::{
    entry_bytes_field, expect_rejected, find_array, minimal_manifest, parse_to_value_map,
    populated_manifest, UNKNOWN_MAP_NONCANONICAL,
};
use crate::vault::manifest::{
    decode_manifest, ManifestError, BLOCK_FINGERPRINT_LEN, KEY_BLOCK_NAME, KEY_VAULT_UUID,
};
use crate::vault::record::UnknownValue;

// `Value` and `UnknownValue` are imported directly rather than reached
// through `super::*`: as of #569 path 2 the encode path names neither type
// (it borrows through `CanonicalValue` and `UnknownValue::as_value`), so
// `encode.rs` no longer has the `use` lines this module used to inherit.
use super::*;

mod forward_compat;
mod roundtrip;
mod trash_entry;
mod uniqueness;
