//! A borrowing mirror of the CBOR subset `docs/vault-format.md` uses.
//!
//! `ciborium::Value` owns its payloads. That ownership is precisely the defect
//! #547 records: encoding a record meant copying every decrypted field out of
//! its [`SecretString`](crate::crypto::secret::SecretString) wrapper into a
//! `Value::Text`, and then deep-cloning that copy two more times on the way
//! to the wire (`record.rs`'s two `canonical_sort_entries` calls, inner then
//! outer — `encode_canonical_map`'s own clone was already removed in Task 1).
//! A borrowing type serialises straight out of the wrapper, so the copy
//! never exists — as of Task 4, `record::record_to_canonical` /
//! `record::encode` do exactly that, and no call from production `record.rs`
//! into `canonical_sort_entries` survives.
//!
//! [`CanonicalMap`] sorts its own keys at SERIALISE time, per RFC 8949
//! §4.2.1. That is what lets nested maps stay borrowed: the previous design
//! had to sort each level eagerly and materialise a `Value::Map` to hand
//! upward, because `ciborium` emits a `Value::Map`'s entries in iteration
//! order with no recursive sort.
//!
//! **No key buffer is ever materialised.** `CanonicalMap`'s keys are always
//! `&'a str`, and for a CBOR text key the canonical order (RFC 8949 §4.2.1:
//! sort by the deterministic encoding of the key) reduces exactly to
//! ordering on `(byte length, bytes)` — a text head's length prefix is a
//! monotonic function of the string's byte length, so that comparison and
//! "compare the two keys' full CBOR encodings" always agree. The sort
//! therefore reads straight through the borrowed `&str`s and never encodes
//! one into a temporary buffer. This matters because a key here is not
//! always safe to copy: `record.fields` is keyed by user-authored field
//! names living inside an encrypted record — decrypted plaintext, the same
//! class of data `RecordError::DuplicateKey` used to leak by formatting one
//! (#474) — and `record.unknown` / `field.unknown` keys come straight off
//! the wire. The earlier draft of this module claimed the (then-existing)
//! sort buffer "was not secret-bearing"; that claim was false. The fix is
//! not to wipe the buffer — it is to have none.
//!
//! [`CanonicalMap`] and [`CanonicalValue`] have a real production consumer
//! as of Task 4 (#547): `record::record_to_canonical` builds one directly
//! out of a `Record`'s fields, and `record::encode` serialises it via
//! [`to_canonical_vec`] — this file's `encode_canonical_map` counterpart,
//! declared `pub(crate)` (not `pub`) because `record.rs` is an in-crate
//! caller and needs nothing more. An earlier version, also named
//! `to_canonical_vec`, was deleted from this file in review round 1 of
//! Task 2, for returning a `Result<_, CanonicalError>` that was unnameable
//! through `canonical_test_api`, which did not re-export `CanonicalError`.
//! (That sentence cited `task-2-report.md` until the #560 review; the
//! per-task SDD reports live under a gitignored `.superpowers/` and are not
//! in the repo, so the pointer could not be followed — the conclusion is
//! inlined here instead.) `block.rs`'s own plaintext encode was
//! unmigrated as of Task 4 — that changed in Task 5, which moved
//! `block::encode_plaintext` onto `record::record_to_canonical` too (see
//! `canonical/mod.rs`'s module doc for the detail); production `block.rs`
//! calls neither `record::encode` nor `legacy::encode_canonical_map` any
//! more.
//!
//! A THIRD consumer joined later, on a separate slice: the
//! cbor-residue-closeout follow-up (#569) migrated
//! `unlock::bundle::IdentityBundle::to_canonical_cbor` onto `CanonicalMap`
//! directly (not through `record_to_canonical` — the bundle's fields don't
//! share a `Record`'s shape), eliminating four long-term secret-key copies
//! per encode. Which files call this module is deliberately not tracked as
//! a running list past this point, for the reason `canonical/mod.rs`'s own
//! module doc gives for not enumerating them at all: read the callers
//! directly (`grep -rn "CanonicalMap::with_capacity" core/src`) rather than
//! trusting a count that has already needed correcting twice.
//!
//! [`CanonicalMap`] / [`CanonicalValue`] are `pub(crate)`, matching the
//! `canonical` module they live in — and as of the #560 review that is
//! true of the DECLARATIONS, not merely of the effective visibility. Both
//! types (and `CanonicalMap`'s `with_capacity` / `push`) were declared
//! bare `pub` while this paragraph and three others already claimed
//! `pub(crate)`; the crate boundary came entirely from `mod value;` being
//! private and `vault/mod.rs`'s `pub(crate) mod canonical;`. That is open
//! issue #559, and the risk it names is real: changing one keyword in
//! ANOTHER file would have published both types — and, through
//! [`CanonicalValue::Borrowed`], the `#[non_exhaustive]` `ciborium::Value`
//! — with no local signal, because the items themselves said `pub`. The
//! declarations now carry the restriction they are documented as having.
//! An earlier version of this branch made
//! them `pub` instead, re-exported through a `#[doc(hidden)]`
//! `vault::canonical_test_api` module, so that `core/tests/
//! canonical_value_equivalence.rs` could construct them directly from an
//! integration test (`--cfg test` is not propagated to dependent crates, so
//! a `#[cfg(test)]` item is invisible there). The final whole-branch review
//! of #547 found that reasoning wrong on two counts: it put a third-party
//! `#[non_exhaustive]` enum (`ciborium::Value`, via
//! [`CanonicalValue::Borrowed`]) into this crate's public API surface for a
//! type whose stated purpose is decades-long readability — the exact
//! pattern `cbor::secret_tree`'s module doc records rejecting, for the same
//! reason, for `SecretValueTree`/`SecretEntries` — and the premise that the
//! byte-identity proof *needed* to be an integration test was itself false:
//! a `#[cfg(test)] mod tests` beside this file runs on every CI run just as
//! an integration test does. That proof now lives in this file's own test
//! module, `value/tests.rs` (moved out of this file by #603);
//! `canonical_test_api` and the integration test file are gone.
//!
//! Neither [`CanonicalValue`] nor [`CanonicalMap`] derives `Debug`. That is
//! deliberate, not an oversight — a type that borrows secret-bearing text
//! and bytes should not gain a formatter that prints them; do not add one.
//!
//! [`CanonicalValue::Borrowed`] holds a `&'a ciborium::Value`, so
//! `ciborium::Value` reaches this file's public-to-the-crate surface, but
//! not the crate's *external* one: both [`CanonicalValue`] and [`Value`]
//! are `pub(crate)` / re-exported at `pub(crate)`, so a future `ciborium`
//! major-version bump stays an ordinary internal dependency bump, not a
//! semver-relevant one for `secretary-core` itself.

use ciborium::Value;
use serde::ser::{SerializeMap as _, SerializeSeq as _};
use serde::{Serialize, Serializer};

use super::CanonicalError;
use crate::cbor::classify_ser;
use crate::crypto::secret::SecretBytes;

/// One value in a canonical map or array. Every arm either borrows or is a
/// scalar; no arm owns a byte string.
pub(crate) enum CanonicalValue<'a> {
    /// Borrowed UTF-8 text — typically `SecretString::expose()`.
    Text(&'a str),
    /// Borrowed bytes — typically `SecretBytes::expose()` or a uuid array.
    Bytes(&'a [u8]),
    /// An unsigned integer (clocks, versions, timestamps).
    Uint(u64),
    /// A boolean (`tombstone`).
    Bool(bool),
    /// A nested map, which sorts its own keys when serialised.
    Map(CanonicalMap<'a>),
    /// A homogeneous sequence (`tags`, `records`).
    Array(Vec<CanonicalValue<'a>>),
    /// A forward-compat unknown value, emitted verbatim.
    ///
    /// This version cannot know a future version's shape, so the subtree is
    /// passed through as a borrow rather than mirrored. It costs no copy.
    /// See the module doc for the public-API-surface consequence of this
    /// arm holding a `&'a ciborium::Value`.
    Borrowed(&'a Value),
}

/// A CBOR map whose keys are sorted at serialise time.
///
/// Construct with [`Self::with_capacity`] and [`Self::push`]; the push order
/// is irrelevant, because [`Serialize`] imposes the canonical order.
pub(crate) struct CanonicalMap<'a>(Vec<(&'a str, CanonicalValue<'a>)>);

impl<'a> CanonicalMap<'a> {
    /// An empty map with room for `n` entries.
    pub(crate) fn with_capacity(n: usize) -> Self {
        Self(Vec::with_capacity(n))
    }

    /// Append an entry. Order is not significant — [`Serialize`] sorts.
    ///
    /// Infallible **by design**, and duplicate keys are rejected later, at
    /// [`to_canonical_vec`] (#586). Making this fallible would put a `?` on
    /// **55** production call sites whose keys are provably-unique `KEY_*`
    /// literals, to catch a condition only the other **7** can create —
    /// the runtime-keyed pushes in six forward-compat `unknown` loops
    /// (`manifest/encode.rs` x3, `record.rs` x2, `block.rs` x1) plus
    /// `record.rs`'s field-name push. The single choke point catches every
    /// construction path, including ones nobody has written yet.
    ///
    /// (Counts measured, not estimated: a prior version of this comment
    /// said "~30" and "only two of them", undercounting by ~1.8x and ~3x.)
    pub(crate) fn push(&mut self, key: &'a str, value: CanonicalValue<'a>) {
        self.0.push((key, value));
    }

    /// Indices into `self.0` in RFC 8949 §4.2.1 canonical key order.
    ///
    /// Specialised to TEXT keys (the only kind this type supports):
    /// ordering on `(byte length, bytes)` is exactly equivalent to
    /// ordering on each key's full CBOR encoding, because a CBOR text
    /// head's length prefix is a monotonic function of the string's byte
    /// length. The comparator therefore never encodes a key — it reads
    /// straight through the borrowed `&str`s, materialising nothing but a
    /// `Vec<usize>` of indices. That matters when the keys are decrypted
    /// plaintext (record field names): there is no key buffer here to wipe
    /// because none is ever built.
    ///
    /// `.len()` on `&str` is BYTE length, not char count — load-bearing: a
    /// multi-byte UTF-8 key (e.g. 3-byte "日") must sort by its 3 CBOR
    /// payload bytes, not by its 1 char, or the order would diverge from
    /// the real CBOR head.
    ///
    /// Extracted from [`Serialize`] in #586 so the duplicate-key check and
    /// the serialiser cannot drift onto two different orderings — the
    /// check's whole claim is that adjacency in THIS order means equality.
    ///
    /// Both properties above are pinned in this file's own test module
    /// (`value/tests.rs`):
    /// `len_then_bytes_matches_full_cbor_encoding_order` (a proptest for
    /// the general equivalence) and
    /// `map_key_sort_crosses_head_length_boundary_and_uses_byte_not_char_length`
    /// (a key pair that sorts the other way under a char-count comparator).
    fn canonical_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.0.len()).collect();
        order.sort_by(|&a, &b| {
            let (ka, kb) = (self.0[a].0, self.0[b].0);
            ka.len()
                .cmp(&kb.len())
                .then_with(|| ka.as_bytes().cmp(kb.as_bytes()))
        });
        order
    }

    /// Reject a map that carries the same key twice, at this level or any
    /// nested [`CanonicalValue::Map`] / [`CanonicalValue::Array`] below it
    /// (#586).
    ///
    /// Equal keys sort adjacently under [`Self::canonical_order`], so one
    /// pass over consecutive pairs is exhaustive — there is no need to
    /// compare every pair.
    ///
    /// **`CanonicalValue::Borrowed` is deliberately not walked.** That arm
    /// holds a forward-compat `unknown` subtree from a future format
    /// version, where a duplicate key is the documented v1 residual
    /// (crypto-design §6.2 rules 1 and 5 are scoped to material the reader
    /// *interprets*). Walking into it would narrow a frozen decoder and
    /// reject the `*__rule5_duplicate_key` corpus rows that v1 accepts by
    /// design.
    fn check_no_duplicate_keys(&self) -> Result<(), CanonicalError> {
        let order = self.canonical_order();
        for (position, pair) in order.windows(2).enumerate() {
            if self.0[pair[0]].0 == self.0[pair[1]].0 {
                // The SECOND of the two, so the ordinal names the entry
                // that made the map ambiguous rather than the one that was
                // there first.
                return Err(CanonicalError::DuplicateKey {
                    index: position + 1,
                });
            }
        }

        for (_, value) in &self.0 {
            value.check_no_duplicate_keys()?;
        }
        Ok(())
    }

    /// Upper bound on this map's CBOR encoding length, for pre-reserving.
    /// Same contract as [`super::cbor_size_bound`]: over is harmless, under
    /// reopens the realloc hazard.
    ///
    /// Module-private (not `pub(crate)`): every caller — this impl's own
    /// recursive `CanonicalValue::size_bound` arm and [`to_canonical_vec`]
    /// — lives in this same file, so there is no cross-module need. An
    /// earlier round of this task over-widened both `size_bound` fns to
    /// `pub(crate)` without checking for one — unlike [`to_canonical_vec`]
    /// itself (a real `record.rs` caller), neither `size_bound` has ever
    /// had a caller outside this file. Narrowed back per review. (`CanonicalMap`
    /// / `CanonicalValue` themselves were `pub`, for `canonical_test_api`'s
    /// cross-crate integration-test reach, at the time this comment was
    /// first written; both are `pub(crate)` now — see the module doc.)
    fn size_bound(&self) -> usize {
        super::HEAD_MAX
            + self
                .0
                .iter()
                .map(|(k, v)| super::HEAD_MAX + k.len() + v.size_bound())
                .sum::<usize>()
    }
}

impl CanonicalValue<'_> {
    /// Recurse [`CanonicalMap::check_no_duplicate_keys`] through the two
    /// arms that can contain a map. See that method for why
    /// [`Self::Borrowed`] is deliberately absent from this walk.
    fn check_no_duplicate_keys(&self) -> Result<(), CanonicalError> {
        match self {
            Self::Map(m) => m.check_no_duplicate_keys(),
            Self::Array(items) => items.iter().try_for_each(Self::check_no_duplicate_keys),
            Self::Text(_) | Self::Bytes(_) | Self::Uint(_) | Self::Bool(_) | Self::Borrowed(_) => {
                Ok(())
            }
        }
    }

    /// Upper bound on this value's CBOR encoding length. See
    /// [`CanonicalMap::size_bound`] for the contract and for why this is
    /// module-private, not `pub(crate)`.
    fn size_bound(&self) -> usize {
        match self {
            Self::Text(t) => super::HEAD_MAX + t.len(),
            Self::Bytes(b) => super::HEAD_MAX + b.len(),
            Self::Uint(_) | Self::Bool(_) => super::HEAD_MAX,
            Self::Map(m) => m.size_bound(),
            Self::Array(items) => {
                super::HEAD_MAX + items.iter().map(Self::size_bound).sum::<usize>()
            }
            Self::Borrowed(v) => super::cbor_size_bound(v),
        }
    }
}

impl Serialize for CanonicalMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // RFC 8949 §4.2.1 canonical key order, specialised to TEXT keys
        // (the only key type this type supports): ordering on
        // `(byte length, bytes)` is exactly equivalent to ordering on each
        // key's full CBOR encoding, because a CBOR text head's length
        // prefix is a monotonic function of the string's byte length. So
        // this comparator never encodes a key — it reads straight through
        // the borrowed `&str`s in `self.0` and materialises nothing. There
        // is no key buffer here to worry about being secret-bearing (see
        // the module doc): nothing is copied out of the key to begin with.
        //
        // The general equivalence claim in the paragraph above — ordering
        // on `(byte length, bytes)` matches ordering on the full CBOR
        // encoding, for any pair of strings — is pinned by the proptest
        // `len_then_bytes_matches_full_cbor_encoding_order`, in this
        // file's own test module, `value/tests.rs` (#567).
        //
        // `.len()` on `&str` is BYTE length, not char count — load-bearing:
        // a multi-byte UTF-8 key (e.g. 3-byte "日") must sort by its 3 CBOR
        // payload bytes, not by its 1 char, or the order would diverge from
        // the real CBOR head. `map_key_sort_crosses_head_length_boundary_and_uses_byte_not_char_length`,
        // in this file's own test module (`value/tests.rs`), pins this with
        // a key pair that would sort the other way under a char-count
        // comparator.
        // (That citation read `core/tests/canonical_value_equivalence.rs`
        // until the #560 review — a file this branch DELETED when the
        // proof moved in here; the test survived the move, only its home
        // changed.)
        let order = self.canonical_order();

        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for i in order {
            let (key, value) = &self.0[i];
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl Serialize for CanonicalValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Text(t) => serializer.serialize_str(t),
            Self::Bytes(b) => serializer.serialize_bytes(b),
            Self::Uint(u) => serializer.serialize_u64(*u),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Map(m) => m.serialize(serializer),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Borrowed(v) => v.serialize(serializer),
        }
    }
}

/// Serialise a [`CanonicalMap`] to canonical CBOR bytes.
///
/// `pub(crate)`: this is reintroduced alongside its first real production
/// caller (`record::record_to_canonical`'s `encode`, #547 Task 4), so
/// nothing needs the `pub` + `canonical_test_api` re-export workaround an
/// earlier build-sequence step used to keep `CanonicalMap`/`CanonicalValue`
/// out of `dead_code` before either had a production consumer.
///
/// The output buffer is pre-reserved against the map's size-bound estimate
/// so `into_writer` cannot grow it: a realloc copies to a new block and
/// frees the old one **unwiped**, and on the record path that buffer holds
/// decrypted plaintext.
///
/// Returns [`SecretBytes`], filled through the wrapper (#588): every caller
/// encodes secret material, and wrapping at the return expression one frame
/// up left both error paths below dropping a written plain `Vec<u8>`.
pub(crate) fn to_canonical_vec(map: &CanonicalMap<'_>) -> Result<SecretBytes, CanonicalError> {
    // #586: reject an ambiguous map BEFORE encoding it, so no duplicate key
    // can reach a signature over a VAULT BODY. This is the choke point the
    // four vault-body encode paths (manifest, record, block, bundle) funnel
    // through — see `CanonicalMap::check_no_duplicate_keys` for why the
    // check lives here rather than on `push`, and for why forward-compat
    // `Borrowed` subtrees are deliberately outside the walk.
    //
    // Scope it exactly. This is the choke point for the four VAULT-BODY
    // encoders and NOT the crate's only duplicate-key check: `identity::card`
    // and `sync::state` build `ciborium::Value` maps and reach
    // `legacy::{encode_canonical_map, canonical_sort_entries}` instead, which
    // carry their own — see `super::dedupe` (#602). The two checks are
    // deliberately separate implementations over two different types, not one
    // shared walk, but they agree on the rule and on the meaning of
    // `DuplicateKey`'s ordinal.
    //
    // The one behavioural difference is this walk's `Borrowed` carve-out
    // below, which `dedupe`'s has no analogue for — and that asymmetry is
    // structural, not an oversight: a `Borrowed` arm is a forward-compat
    // `unknown` subtree, and neither `ContactCard` (which rejects unknown
    // fields outright) nor `SyncState` (two typed fields, no `unknown` bag)
    // can carry one.
    map.check_no_duplicate_keys()?;

    let bound = map.size_bound();
    // #588: the buffer is wrapped BEFORE the fill, so both error returns
    // below drop (and wipe) a written buffer instead of a plain `Vec<u8>`.
    // On the bundle path it holds every identity secret key.
    SecretBytes::try_build(Vec::with_capacity(bound), |buf| {
        ciborium::ser::into_writer(map, &mut *buf)
            .map_err(|e| CanonicalError::CborEncode(classify_ser(&e)))?;

        // Real runtime check, not `debug_assert!`: this crate's only
        // `debug-assertions = true` is `core/fuzz/Cargo.toml`, which is
        // `exclude`d from the workspace, so a `debug_assert!` here would be a
        // no-op in `cargo test --release`, in `cargo build --release`, and in
        // every shipped artifact. Mirrors `legacy::encode_canonical_map`'s
        // check exactly. This DETECTS an under-reserve after the fact — by the
        // time it runs, `into_writer` has already grown the buffer if it
        // needed to, and the old (possibly plaintext-bearing) allocation is
        // already freed unwiped. It is a tripwire for a future
        // `ciborium::Value` variant `size.rs` cannot name, not a preventive
        // guarantee.
        if buf.len() > bound {
            return Err(CanonicalError::CapacityBoundExceeded {
                actual: buf.len(),
                bound,
            });
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
