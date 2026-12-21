//! Data-free classification of `ciborium` codec errors.
//!
//! `ciborium`'s error types implement `Display` as `write!(f, "{:?}", self)` —
//! the **Debug** rendering. `ciborium::de::Error::Semantic(_, String)` and
//! `ciborium::ser::Error::Value(String)` each carry a `serde::de::Error::custom`
//! message, and serde's standard `invalid_type` / `invalid_value` messages embed
//! the offending VALUE. Stringifying such an error into a `core` error variant
//! therefore risks copying decrypted vault plaintext into a message that both
//! platform UIs render and log.
//!
//! Every production `from_reader` call in this crate currently deserializes into
//! `ciborium::value::Value`, which accepts any CBOR item and so cannot raise a
//! value-bearing `Semantic`. **That is a content-traced claim about a
//! third-party crate** — a version bump or a single future typed `from_reader`
//! would invalidate it with no diff near any error definition and no failing
//! test. This module removes the need for the claim: the message is discarded
//! at the boundary, so it cannot reach an error variant regardless of what
//! upstream does.
//!
//! The ENCODE-side branches (`classify_ser`, and every `CborEncode` variant
//! it feeds) are defensive and not unit-testable through any value this crate
//! constructs (#484). `ciborium` 0.2.2 itself raises `ser::Error::Value` in
//! one place, a tag value its tag serializer refuses, which nothing here
//! builds; no `Serialize` impl in this crate calls `serde::ser::Error::custom`,
//! the only other source; and every writer is a `Vec<u8>`, whose writes do
//! not fail. The two `classify_ser` tests below hand it a hand-built error
//! instead. Do not hunt for an input.
//!
//! See `docs/superpowers/specs/2026-08-05-474-error-payload-hygiene-design.md`.
//!
//! Split into a directory module (#547 Task 3): this file keeps the codec
//! error classification; `secret_tree` (a private submodule) holds
//! `SecretValueTree` / `SecretEntries`, the zeroize-on-drop wrapper for
//! what `ciborium::de::from_reader` itself allocates while parsing — a
//! different concern from the error classification above, kept as one
//! further file rather than split again since it stays comfortably under
//! the project's 500-line-per-file threshold on its own.

use std::fmt;

// Task 3 (fix round 1, controller ruling R12) gated this whole submodule
// behind `#[cfg(test)]` because `SecretValueTree` / `SecretEntries` had no
// production caller yet: an earlier version instead made both types fully
// `pub` plus a `#[doc(hidden)] pub cbor_test_api` re-export to dodge
// `dead_code`, which put a third-party `#[non_exhaustive]` enum
// (`ciborium::Value`) into three public function signatures of a crate
// whose stated purpose is decades-long readability. Task 6 (#547) gave
// `SecretValueTree` its first real caller (`record::decode` /
// `block::decode_plaintext`), so the module itself became unconditionally
// compiled. Task 7 (#548) gives `SecretEntries` its own first production
// caller — `unlock::bundle::IdentityBundle::from_canonical_cbor` — so its
// struct/impl/Drop definitions in `secret_tree/mod.rs` are no longer
// individually `#[cfg(test)]`-gated either; both types are unconditionally
// `pub(crate)`.
mod secret_tree;

pub(crate) use secret_tree::{SecretEntries, SecretValueTree};

// Unconditional as of Task 2 (#561): `from_secret_reader` now has five
// production call sites (`unlock::bundle`, `vault::block`,
// `vault::manifest::decode`, `vault::record` x2) — six until #569 path 2
// deleted `manifest::encode::unknown_value_inner`, which held the manifest
// module's second — so the `#[cfg(test)]` gate this comment used to
// describe — and the `dead_code` / `unused_imports` failures it existed to
// avoid — no longer apply. `from_secret_reader` stays `pub(crate)`: no
// `pub` + `#[doc(hidden)]` workaround, matching what controller ruling R12
// rejected the first time this situation came up in this file
// (`mod secret_tree;` above). `CBOR_SCRATCH_LEN` is NOT re-exported here —
// unlike `from_secret_reader`, no caller outside `scratch.rs` itself names
// it (verified: `pub(crate) use scratch::{from_secret_reader,
// CBOR_SCRATCH_LEN};`, the form an earlier draft of this task used, reds
// `cargo clippy --release --workspace --tests -- -D warnings` with
// `unused_imports` on `CBOR_SCRATCH_LEN` — confirmed by running it).
mod scratch;

pub(crate) use scratch::from_secret_reader;

// The byte-level well-formedness and rule-4 walk `record::decode` runs before
// ciborium (#641). `pub(crate)`, like `from_secret_reader`.
mod well_formed;

pub(crate) use well_formed::{walk_first_item, WalkFault};

// `wipe_leaked_value` wipes a single, already-yielded `ciborium::Value` in
// place — for a caller of `SecretEntries::take_next` (or similar) that
// folds a yielded value into NOTHING (an early return that never examines
// it) rather than into a zeroizing wrapper. Unconditional, not test-only:
// `unlock::bundle::from_canonical_cbor`'s non-string-key and
// unknown-field early returns are real production call sites (#548
// fix-round-1 G1). See the function's own doc for the seam this closes.
pub(crate) use secret_tree::wipe_leaked_value;

// `wipe_calls` counts wipe invocations on the thread-local `WIPE_CALLS`
// counter shared by `SecretValueTree` and `SecretEntries` (#547/#548).
// Test-only: re-exported here so a CALLER's test module can pin that its
// own production decode path actually invokes a wipe, not merely that
// `secret_tree`'s own tests can — the compile error pins the binding's
// shape, `secret_tree/tests.rs` pins the mechanism, and this re-export is
// what lets a caller pin the composition of the two.
//
// WHICH caller modules do so is deliberately NOT enumerated here. The list
// that stood in this comment was already wrong when the #560 review read
// it — Task 7b had added `vault::manifest` without updating it, and
// `vault::block` gained one during that review, so a two-name list was
// stale in both directions. That is ruling R11's case exactly, and the
// same treatment `vault::canonical`'s re-export comment already takes:
// `grep -rn "crate::cbor::wipe_calls()" core/src` answers it in one
// command and cannot go stale. Prefer that over a cached grep result
// nothing validates.
#[cfg(test)]
pub(crate) use secret_tree::wipe_calls;

/// crypto-design §6.2 rule 6: the longest chain of arrays, maps and tags a
/// canonical-CBOR document may hold, its outermost item included (#667). A
/// scalar is not a level.
///
/// It is exactly the recursion limit `ciborium` 0.2.2 applies to every
/// parse, which every reader in this crate has enforced since v1, so stating
/// it narrowed nothing a reader ACCEPTS. It is not exact about which rule a
/// rejection REPORTS: `ciborium` charges no level for a bignum tag over a
/// DEFINITE-length byte string of at most 16 bytes, so on its paths a body
/// whose 257th level is one is rejected under another rule rather than for
/// depth (#666, CLOSED on the three walk paths — see below). The byte walk
/// that `record::decode` (#641), `decode_manifest` (#666) and
/// `block::decode_plaintext` (#666) each run FIRST enforces it itself, tags
/// of every kind included, so on those three the bignum edge above is
/// answered as `RecursionLimit` before `ciborium` ever sees the tag.
/// `core/tests/nesting_depth_seeds.rs::every_decode_path_enforces_exactly_the_v1_limit`
/// fails if `ciborium`'s limit ever stops equalling it, for arrays, tags,
/// indefinite containers and map-key chains, on the paths that still rely on
/// `ciborium` for it — **two** of the five since #666
/// (`ContactCard::from_canonical_cbor` and
/// `IdentityBundle::from_canonical_cbor`), not four. It said four until
/// #666 wired the walk into `decode_manifest` and `block::decode_plaintext`;
/// that test's own doc carries the same correction, and this constant was
/// the copy left behind (PR #689 review). `UnknownValue::from_canonical_cbor` is not a
/// row of its own: it parses through the same `from_secret_reader` as the
/// manifest, block and bundle rows.
pub const V1_MAX_NESTING_DEPTH: usize = 256;

/// Which upstream codec failure occurred, with no payload of its own.
///
/// A fieldless enum is provably data-free: every value is a compile-time
/// constant, so no runtime content can ride along. This is the same property
/// the Android log guard relies on when it renders a cause chain as
/// fully-qualified type names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborErrorKind {
    /// The reader or writer returned an I/O error.
    Io,
    /// The byte stream was not well-formed CBOR.
    Syntax,
    /// Nesting exceeded crypto-design §6.2 rule 6 ([`V1_MAX_NESTING_DEPTH`]):
    /// reported by the byte walk on the record path, and by `ciborium`'s
    /// equal recursion limit on every other path.
    RecursionLimit,
    /// The decoder rejected a well-formed item on semantic grounds. The
    /// upstream message explaining *which* item is deliberately discarded —
    /// it is the one field in either upstream error that can carry data.
    Semantic,
    /// A value could not be serialized. The upstream description is
    /// discarded for the same reason as [`Self::Semantic`].
    Serialization,
}

impl CborErrorKind {
    /// Fixed human label. `&'static str` by construction.
    fn label(self) -> &'static str {
        match self {
            Self::Io => "CBOR I/O error",
            Self::Syntax => "CBOR syntax error",
            Self::RecursionLimit => "CBOR recursion limit exceeded",
            Self::Semantic => "CBOR semantic error",
            Self::Serialization => "CBOR serialization error",
        }
    }
}

/// A classified `ciborium` failure, carrying no upstream text.
///
/// `offset` is a byte position within the input, kept because it is the single
/// most useful datum when debugging a genuinely corrupt vault.
///
/// **Deliberate residual disclosure:** an offset into decrypted plaintext is a
/// weak length oracle — "duplicate at offset 41" narrows the possible lengths
/// of preceding field names. It is accepted because vault file sizes are
/// already visible on disk to anyone who can read the folder, so the threat
/// model treats plaintext *size* as disclosed. Recorded so the trade is
/// explicit rather than assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborFault {
    /// What went wrong.
    pub kind: CborErrorKind,
    /// Byte offset into the input, when the codec reported one.
    pub offset: Option<usize>,
}

impl fmt::Display for CborFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.offset {
            Some(off) => write!(f, "{} at byte offset {off}", self.kind.label()),
            None => write!(f, "{}", self.kind.label()),
        }
    }
}

/// Classify a decode error, discarding any upstream message.
///
/// Generic over the reader's I/O error type because `ciborium::de::Error<E>`
/// is — which is exactly why these were stringified originally (see the
/// pre-existing note on `RecordError::CborEncode`). Projecting to a
/// non-generic `CborFault` sidesteps that without `#[from]`.
pub fn classify_de<E>(e: &ciborium::de::Error<E>) -> CborFault {
    use ciborium::de::Error;
    match e {
        Error::Io(_) => CborFault {
            kind: CborErrorKind::Io,
            offset: None,
        },
        Error::Syntax(off) => CborFault {
            kind: CborErrorKind::Syntax,
            offset: Some(*off),
        },
        // The `String` is intentionally not bound — see the module doc.
        Error::Semantic(off, _) => CborFault {
            kind: CborErrorKind::Semantic,
            offset: *off,
        },
        Error::RecursionLimitExceeded => CborFault {
            kind: CborErrorKind::RecursionLimit,
            offset: None,
        },
    }
}

/// Classify an encode error, discarding any upstream description.
pub fn classify_ser<E>(e: &ciborium::ser::Error<E>) -> CborFault {
    use ciborium::ser::Error;
    match e {
        Error::Io(_) => CborFault {
            kind: CborErrorKind::Io,
            offset: None,
        },
        // The `String` is intentionally not bound — see the module doc.
        Error::Value(_) => CborFault {
            kind: CborErrorKind::Serialization,
            offset: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_de_maps_syntax_to_kind_and_offset() {
        let e: ciborium::de::Error<std::io::Error> = ciborium::de::Error::Syntax(41);
        let fault = classify_de(&e);
        assert_eq!(fault.kind, CborErrorKind::Syntax);
        assert_eq!(fault.offset, Some(41));
    }

    #[test]
    fn classify_de_maps_recursion_limit() {
        let e: ciborium::de::Error<std::io::Error> = ciborium::de::Error::RecursionLimitExceeded;
        let fault = classify_de(&e);
        assert_eq!(fault.kind, CborErrorKind::RecursionLimit);
        assert_eq!(fault.offset, None);
    }

    #[test]
    fn classify_de_maps_io() {
        let e: ciborium::de::Error<std::io::Error> =
            ciborium::de::Error::Io(std::io::Error::other("disk on fire"));
        let fault = classify_de(&e);
        assert_eq!(fault.kind, CborErrorKind::Io);
        assert_eq!(fault.offset, None);
    }

    /// THE test this module exists for. `Semantic`'s `String` is the only
    /// data-bearing field in either upstream error, and serde's standard
    /// `invalid_type` message embeds the offending VALUE. It must not survive
    /// classification, must not appear in `Display`, and must not appear in
    /// `Debug` either — `Debug` is what `{:?}` in an assertion message prints.
    #[test]
    fn classify_de_discards_the_semantic_message() {
        const MARKER: &str = "amex-cvv-4111111111111111";
        let e: ciborium::de::Error<std::io::Error> =
            ciborium::de::Error::Semantic(Some(7), MARKER.to_string());

        let fault = classify_de(&e);

        assert_eq!(fault.kind, CborErrorKind::Semantic);
        assert_eq!(fault.offset, Some(7), "the offset is deliberately kept");
        assert!(
            !format!("{fault}").contains(MARKER),
            "Display leaked the semantic message: {fault}"
        );
        assert!(
            !format!("{fault:?}").contains(MARKER),
            "Debug leaked the semantic message: {fault:?}"
        );
    }

    #[test]
    fn classify_ser_discards_the_value_message() {
        const MARKER: &str = "ex-wife-lawyer-password";
        let e: ciborium::ser::Error<std::io::Error> =
            ciborium::ser::Error::Value(MARKER.to_string());

        let fault = classify_ser(&e);

        assert_eq!(fault.kind, CborErrorKind::Serialization);
        assert!(!format!("{fault}").contains(MARKER));
        assert!(!format!("{fault:?}").contains(MARKER));
    }

    #[test]
    fn classify_ser_maps_io() {
        let e: ciborium::ser::Error<std::io::Error> =
            ciborium::ser::Error::Io(std::io::Error::other("nope"));
        assert_eq!(classify_ser(&e).kind, CborErrorKind::Io);
    }

    #[test]
    fn display_renders_offset_when_present_and_omits_it_when_absent() {
        let with = CborFault {
            kind: CborErrorKind::Syntax,
            offset: Some(12),
        };
        assert_eq!(format!("{with}"), "CBOR syntax error at byte offset 12");

        let without = CborFault {
            kind: CborErrorKind::RecursionLimit,
            offset: None,
        };
        assert_eq!(format!("{without}"), "CBOR recursion limit exceeded");
    }
}
