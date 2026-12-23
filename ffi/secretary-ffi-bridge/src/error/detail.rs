//! The ONLY place in the bridge permitted to build a detail string.
//!
//! `#474` made every `core` error payload data-free by construction — no
//! `core` variant interpolates a runtime string into its `#[error]`
//! message. That guarantee is worthless if the bridge is free to hand-roll
//! its own `format!("{e}")` at ~110 call sites, because a future call site
//! could interpolate a decrypted field name, a raw path, or any other
//! secret-bearing runtime value with nobody the wiser. This module closes
//! that gap: every bridge-authored detail string is built through one of
//! the sanctioned constructors below, and every constructor's `e: &impl
//! GatedDetail` bound only accepts a type whose `impl GatedDetail for X`
//! line lives in THIS file.
//!
//! `impl GatedDetail for X` is a **security decision** — a claim that
//! `X`'s `Display` output carries no vault plaintext, password, mnemonic,
//! or key bytes. Every impl outside this file fails CI (guard rule E4);
//! keeping all of them here means one file review covers the entire
//! allowlist rather than trusting it to stay implicit across the crate.
//!
//! That one-file-review property needs guard rule **E6** to actually hold
//! (#515 I5). Rust privacy is module-SUBTREE scoped, so `mod ext;` here
//! plus `#[path]` would let a DESCENDANT module in an unreviewed file mint
//! a `Detail` from arbitrary runtime text — the compiler permits it, and
//! the reviewer of this file sees only the one-line `mod`. E6 denies both
//! halves: a `Detail(` constructor written anywhere else in the bridge,
//! and any submodule declared here beyond `private` and `tests`.
use std::path::Path;

/// A diagnostic string built by a sanctioned constructor in THIS module.
///
/// The inner field is private, so a `Detail` is constructible only from
/// `error::detail` **and its descendant modules** — Rust privacy is scoped to
/// the defining module's SUBTREE, not to a file, and a descendant can live in
/// its own file (`mod ext;` plus `#[path]`). This module declares exactly two,
/// `private` and `tests`, neither of which mints one from caller-supplied
/// text, and guard rule **E6** pins BOTH halves: the `Detail(` constructor may
/// be written nowhere else in the bridge, and no third submodule may be
/// declared here. Earlier versions of this sentence said "only from inside
/// `detail.rs`", which is what the module docstring's one-file-review claim
/// needs and is NOT what the language provides on its own (#515 I5).
/// Every gated payload position in the bridge is declared
/// `Detail`, which makes `detail: format!(…)` — and every other way of
/// HANDING OVER a `String`, including the pattern-bind, build-then-mutate,
/// function-parameter and dotless-reassignment shapes rule E3 cannot see — a
/// TYPE ERROR at every call site in this crate and in every downstream crate.
///
/// # The precise scope of that claim
///
/// It is about the ASSIGNMENT, not about reachability of every runtime string.
/// No constructor below accepts a caller-supplied `String` or `&str` (the one
/// that did, `from_core_gated`, was replaced in #500's fix round by
/// `repair_rejection`, which takes the whole `VaultError` and destructures
/// it here) — but `gated` and its siblings take `&impl GatedDetail`, and one
/// allowlisted impl, `std::io::Error`, is a CARRIER whose `Display` renders
/// whatever it was built from. `detail::gated(&io::Error::other(runtime))`
/// therefore still reaches a gated field, in this crate only. That is the
/// documented `detail::gated(&Wrap(…))` class the guard's control corpus
/// records as ACCEPTED, not a hole this newtype claims to close. What the
/// newtype closes is the far larger surface of a bare `String` arriving from
/// anywhere at all, and it closes it completely for DOWNSTREAM crates, which
/// cannot name `GatedDetail` (it is `pub(crate)` and sealed).
///
/// # What this type does and does not claim
///
/// It claims exactly one thing: **this string came out of a reviewed
/// constructor below.** It does NOT claim that a struct holding one carries
/// no secrets. `FfiAddedRecipient` and `FfiWideningReport`
/// (`crate::repair::preview`) deliberately carry decrypted plaintext in
/// sibling fields — `display_name`, `block_name` — which stay `String` and
/// must. A `Detail` beside a plaintext `String` is correct, not an
/// inconsistency to "clean up".
///
/// # The guarantee, pinned by `compile_fail` doctests (#515 I6)
///
/// The claims above were, until #515, asserted by nothing: changing
/// `Detail(String)` to `Detail(pub String)` left every guard control and
/// every `cargo test` assertion green, because production code goes on
/// calling `detail::literal(...)` either way. These two doctests run under
/// `cargo test --doc`, inside the already-required `cargo test` job, and
/// use the same technique `core/src/vault/ids.rs` uses for its own
/// role-transposition newtypes.
///
/// A `String` cannot occupy a gated payload position. The error code is
/// PINNED, so a typo'd variant name cannot make this pass for the wrong
/// reason — the vacuity a bare `compile_fail` invites:
///
/// ```compile_fail,E0308
/// use secretary_ffi_bridge::FfiVaultError;
/// let _ = FfiVaultError::CorruptVault { detail: "leaked".to_string() };
/// ```
///
/// ...and a downstream crate cannot mint one, because the inner field is
/// private. That is the half the `pub` re-export in `lib.rs` would
/// otherwise put at risk:
///
/// ```compile_fail,E0423
/// use secretary_ffi_bridge::Detail;
/// let _ = Detail("leaked".to_string());
/// ```
///
/// Both must keep FAILING to compile. If either starts succeeding, the
/// doctest fails loudly — which is the point, since a silent regression
/// here unwinds #500 entirely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail(String);

impl Detail {
    /// Borrow the rendered text. The only read path a wrapper crate needs
    /// that does not consume the value.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume into the owned `String` the binding wrapper crates project
    /// across the FFI (uniffi's `VaultError` must carry a UDL `string`;
    /// PyO3 exceptions take a message). This is a PROJECTION, not a gate —
    /// see the spec's §4.
    pub fn into_string(self) -> String {
        self.0
    }

    /// Test-only escape hatch, absent from every non-test build.
    ///
    /// Wrapper-crate unit tests construct `FfiVaultError` values directly and
    /// cannot otherwise obtain a `Detail`. Gated behind a non-default Cargo
    /// feature that only `[dev-dependencies]` enables, so under resolver v2
    /// this function DOES NOT EXIST in `cargo build --release`. That is
    /// enforced by `cargo build --release --workspace` in CI: `cargo test`
    /// and `cargo clippy --tests` both compile a production call to it
    /// CLEAN once a consumer wires the dev-dependency.
    ///
    /// RE-VERIFIED on this workspace (#500 Task 3 Step 6b) rather than on the
    /// synthetic two-crate probe Task 1 had to use, now that `ffi-uniffi` and
    /// `desktop` request the feature from `[dev-dependencies]`. With a
    /// production `pub fn probe_launder(runtime: String) -> Detail` calling
    /// `Detail::for_test` planted in THIS file, the five gates reported error
    /// counts of: `cargo build --release --workspace` 2, `cargo clippy
    /// --release --workspace` 2, `cargo test --release --workspace` **0**,
    /// `cargo clippy --release --workspace --tests` **0**, rustdoc 4.
    ///
    /// The two zeroes are the blind spot, and they are the two gates a
    /// contributor runs by habit — which is the whole reason CI carries a
    /// separate non-test build step. The rustdoc gate is NOT a blind spot
    /// here: this crate is depended on by `ffi-py`, `ffi-uniffi` and
    /// `desktop`, so documenting them makes cargo build this crate's rmeta,
    /// which type-checks these bodies. A leak planted in a LEAF crate would
    /// scan clean there.
    #[cfg(feature = "test-support")]
    pub fn for_test(s: &str) -> Detail {
        Detail(s.to_string())
    }

    /// In-crate counterpart to the `test-support` hatch above.
    ///
    /// A crate cannot list itself as a dev-dependency, so the bridge's own
    /// tests cannot reach the feature-gated `for_test`. `--cfg test` does
    /// apply within the crate, which covers them. The `not(feature = ...)`
    /// guard prevents a duplicate definition when a downstream crate's
    /// dev-dependency turns the feature on during a workspace `cargo test`.
    ///
    /// This does NOT widen the hatch — but the two definitions are excluded
    /// by DIFFERENT mechanisms, and conflating them overstates what the
    /// language guarantees (#515 I5). THIS one is excluded by `cfg(test)`,
    /// which is never active in a `cargo build`: a compiler fact. The
    /// feature-gated one above is excluded by resolver-v2 feature
    /// unification plus `scripts/check-test-support-placement.py`: a
    /// BUILD-CONFIGURATION fact, which is why that script now also pins
    /// `[workspace] resolver = "2"` itself — under resolver 1 the same
    /// `[dev-dependencies]` lines put `for_test` straight into
    /// `cargo build --release`.
    #[cfg(all(test, not(feature = "test-support")))]
    pub(crate) fn for_test(s: &str) -> Detail {
        Detail(s.to_string())
    }
}

impl std::fmt::Display for Detail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lets a `Detail` BE the payload of a `std::io::Error` (#500).
///
/// `io_gated_with_path_and_advice` is the one place in the bridge that mints
/// an `io::Error` from a gated string. Before the newtype it passed a `String`;
/// the obvious post-newtype spelling — `detail::gated_with_path_and_advice(..)
/// .into_string()` — is exactly the trailing-transform shape guard rule E3
/// denies in a gated position, and denies here too (the io payload is a
/// candidate position of its own since #487; verified by execution against the
/// real scan, not assumed). Rather than unwrap at that boundary, the payload
/// simply stays a `Detail`, so the sanctioned call is the WHOLE expression.
///
/// This confers no new construction path: `Error` is a rendering trait over the
/// `Display` impl above, and the inner field stays private. `io::Error`'s own
/// `Display` delegates to the boxed payload's, so the rendered text is
/// byte-identical to what the pre-newtype `String` payload produced.
impl std::error::Error for Detail {}

/// Sealing module (#496). `Sealed` is nameable only from inside `detail.rs`,
/// so an `impl GatedDetail for X` written in ANY other module of this crate
/// fails to compile with "the trait bound `X: Sealed` is not satisfied".
///
/// Guard rule E4 already denies such an impl, but E4 reads TEXT — it is
/// blind to a `macro_rules!`-generated impl and to `use detail::GatedDetail
/// as GD;` spelling the trait under an alias, both disclosed in the guard's
/// LIMITS. Sealing closes the whole class in the compiler, and aliasing the
/// trait name does not help: the alias still cannot reach `Sealed`. E4
/// remains as defence in depth and for the cross-file review story.
///
/// `pub(crate)` on the trait already stopped OTHER CRATES implementing it;
/// this stops other MODULES of this crate.
mod private {
    pub(crate) trait Sealed {}
}

pub(crate) trait GatedDetail: std::fmt::Display + private::Sealed {}

// Core error enums: safe by recursion — scripts/check-error-payload-hygiene.py
// gates each one's payloads at its own definition (rule E1).
impl GatedDetail for secretary_core::vault::VaultError {}
impl GatedDetail for secretary_core::vault::block::BlockError {}
impl GatedDetail for secretary_core::unlock::UnlockError {}
impl GatedDetail for secretary_core::unlock::mnemonic::MnemonicError {}
impl GatedDetail for secretary_core::unlock::vault_toml::VaultTomlError {}
impl GatedDetail for secretary_core::identity::card::CardError {}
impl GatedDetail for secretary_core::crypto::sig::SigError {}
impl GatedDetail for secretary_core::sync::SyncError {}

// Bridge-local, guard-scanned (rule E2 covers their declarations).
impl GatedDetail for crate::vault::manifest::ReplaceManifestError {}
impl GatedDetail for crate::settings::parse::SettingsParseError {}

// Reviewed claims OUTSIDE the guard's registries — each is an E4 allowlist
// entry (#480, scripts/error-payload-hygiene-allowlist.txt) and the claim
// lives in that file's reason column:
impl GatedDetail for std::io::Error {} // CARRIER, not fixed-format: safe only while every construction site's payload is — see allowlist entry
impl GatedDetail for std::num::ParseIntError {} // fixed std phrases, no input echo
impl GatedDetail for std::str::ParseBoolError {} // fixed std phrase, no input echo
impl GatedDetail for secretary_cli::state::StateError {} // all 5 arms secret-free: errno / core-gated SyncError / disclosed lock path / disclosed vault-UUID hex — see allowlist entry

/// A fixed diagnostic sentence written at the call site.
///
/// The counterpart of rule E3's shape-1 acceptance (`detail: "…".to_string()`),
/// which the `Detail` move (#500) turned into a type error at 35 production
/// sites: a private inner field means a `String` — even one built from a
/// literal — can no longer reach a gated position. This constructor is the
/// sanctioned replacement, and it takes `&'static str` for exactly the reason
/// [`gated_with_context`]'s `context` does: a compile-time string cannot carry
/// a decrypted field name, a path, or any other runtime value.
///
/// `&'static str` DISCOURAGES rather than forbids — safe, stable Rust can mint
/// one from runtime data with `String::leak` / `Box::leak`, a caveat that
/// applies equally to every other `&'static str` position in this module and is
/// recorded in the guard's LIMITS. Every live call site passes a literal.
pub(crate) fn literal(text: &'static str) -> Detail {
    Detail(text.to_string())
}

pub(crate) fn gated(e: &impl GatedDetail) -> Detail {
    Detail(e.to_string())
}

pub(crate) fn gated_with_context(context: &'static str, e: &impl GatedDetail) -> Detail {
    Detail(format!("{context}: {e}"))
}

pub(crate) fn uuid_hex(uuid: &[u8; 16]) -> Detail {
    Detail(hex::encode(uuid))
}

pub(crate) fn uuid_hyphenated(uuid: &[u8; 16]) -> Detail {
    Detail(secretary_core::vault::format_uuid_hyphenated(uuid))
}

pub(crate) fn fingerprint_hex(fingerprint: &[u8; 16]) -> Detail {
    Detail(hex::encode(fingerprint))
}

pub(crate) fn gated_for_uuid(
    context: &'static str,
    uuid: &[u8; 16],
    e: &impl GatedDetail,
) -> Detail {
    Detail(format!("{context} {}: {e}", hex::encode(uuid)))
}

pub(crate) fn literal_for_uuid(context: &'static str, uuid: &[u8; 16]) -> Detail {
    Detail(format!("{context} {}", hex::encode(uuid)))
}

pub(crate) fn counted(context: &'static str, n: usize) -> Detail {
    Detail(format!("{context}: {n}"))
}

/// The reason `repair_vault`'s fail-closed gate refused to adopt a block,
/// lifted verbatim out of core's own `RepairRejected` payload (#500).
///
/// The app must surface this — an equal-clock rejection names the recipient
/// delta, and there is no automatic fix — so unlike every other constructor
/// here this one CARRIES a runtime `String` rather than composing compile-time
/// parts. What makes that sound is core's side of the contract: the value is
/// `secretary_core::vault::VaultError::RepairRejected`'s `detail`, reviewed
/// and allowlisted under the guard's rule E1 for `core` (allowlist Section 3,
/// `"repair rejected for block …"`: all eleven shipped producers pass a
/// literal, a fieldless `ClockRelation` Debug, a hyphenated-UUID list, or
/// `format!("{e}")` over another core-gated error). The bridge authors
/// nothing; it only moves core's string across the seam.
///
/// # Why the parameter is the whole `VaultError`
///
/// Taking `reason: String` — which is what this was until the fix round for
/// #500 — made the provenance a COMMENT. Rule E3's allowlist keys on exact
/// text per FILE, and `error/vault/from_core.rs` (`error/vault/mod.rs` until
/// #729) is precisely the `From<VaultError>` match-arm block where a future
/// arm gets added with a conventionally-named
/// `detail` binding, so a second unreviewed
/// `Detail::from_core_gated(detail)` in that same file passed the scan
/// SILENTLY (verified by execution). Taking `&VaultError` and destructuring
/// HERE makes the provenance a compile-time fact instead: the only value that
/// type-checks is a core `VaultError`, and the only field read is the one
/// core's E1 entry vouches for. The allowlist row is gone with it.
///
/// This grants the guard nothing new. `&secretary_core::vault::VaultError` is
/// a STRICT SUBSET of the `&impl GatedDetail` parameter type already in
/// `SAFE_PARAM_TYPES` — `VaultError` is one of the E4-reviewed `GatedDetail`
/// impls above, so every existing `&impl GatedDetail` constructor
/// (`gated`, `gated_with_context`, …) can already be called with one.
///
/// RESIDUAL, stated rather than papered over: a bridge author who
/// hand-constructs `VaultError::RepairRejected { detail: <plaintext>, .. }`
/// and passes it here launders that plaintext. That is not a new hole — it is
/// exactly the `detail::gated(&Wrap(decrypted_key))` class the guard's own
/// control corpus already records as ACCEPTED, and it applies identically to
/// every `&impl GatedDetail` constructor in this module.
///
/// The non-`RepairRejected` arm is unreachable from the single call site (a
/// match arm that has already matched the variant). It renders the whole
/// `Display`, i.e. exactly what [`gated`] would return, so the fallback is
/// safe by the same argument rather than by being unreachable.
pub(crate) fn repair_rejection(e: &secretary_core::vault::VaultError) -> Detail {
    match e {
        secretary_core::vault::VaultError::RepairRejected { detail, .. } => Detail(detail.clone()),
        other => Detail(other.to_string()),
    }
}

/// Append a disclosed filesystem path after an already-gated value (#487).
///
/// `path` is the ALREADY-DISCLOSED class (allowlist Section 2, mirroring
/// `core/src/vault/mod.rs`'s `Io { source }` arm): anyone with read access
/// to the vault folder / state directory can already enumerate every path
/// directly, so echoing one here discloses nothing an attacker with folder
/// access doesn't already have. `e` must already be gated — this fn adds no
/// gating of its own for whatever `e` carries, it only appends the path.
pub(crate) fn gated_with_path(e: &impl GatedDetail, path: &Path) -> Detail {
    Detail(format!("{e}; state file path: {}", path.display()))
}

/// [`gated_with_path`] plus a TRAILING remediation sentence (#496).
///
/// `advice` is `&'static str` — a fixed sentence written at the call site,
/// never runtime content — and it goes LAST on purpose. Routing the §10
/// rollback-baseline diagnostic through `io_gated_with_path` put its
/// remediation advice in `context` position, i.e. at the HEAD, which
/// composed to `"if that file exists, deleting it resets … must be fixed
/// instead: No such file or directory; state file path: /…"` — the clause
/// "if that file exists" preceding the only mention of the file, and the
/// source error reading as a suffix of the advice. The advice was written to
/// be read after the failure it explains, so a constructor that preserves
/// that order is the fix rather than a reworded sentence.
pub(crate) fn gated_with_path_and_advice(
    e: &impl GatedDetail,
    path: &Path,
    advice: &'static str,
) -> Detail {
    // `Detail: Display`, so the inner value interpolates directly. Spelling
    // this `…gated_with_path(e, path).as_str()` would work too, but it is the
    // trailing-transform-after-a-`detail::`-call shape rule E3 denies in a
    // gated position — keeping it out of the tree entirely means the
    // "no `detail::…(…).<anything>`" grep stays a clean invariant.
    Detail(format!(
        "{}; {advice}",
        crate::error::detail::gated_with_path(e, path)
    ))
}

/// Build a `std::io::Error` whose payload is gated, appending a disclosed
/// path and a trailing remediation sentence (#487, reordered in #496).
///
/// `std::io::Error` is allowlisted for `GatedDetail` as a CARRIER: its
/// `Display` renders whatever it was constructed with, so — unlike
/// `ParseIntError` — its safety is a claim about every construction site,
/// not about the type. Guard rule E3 treats the payload argument of
/// `io::Error::new` / `io::Error::other` as a construction site for exactly
/// that reason, and this is the sanctioned way to satisfy it. It is the ONLY
/// such constructor, because this CRATE has exactly one production io mint
/// (the tree has a second, `cli/src/daemon/vault.rs`'s
/// `notify_start_to_sync_error`, outside every scan root — #494; this said
/// "the tree" until #515)
/// (`repair::orchestration`'s §10 baseline read); #487's `io_gated` /
/// `io_gated_with_path` pair was retired in #496 once that site moved off
/// the leading-context ordering and nothing else called them.
///
/// The payload is built through the fully-qualified `crate::error::detail::
/// gated_with_path_and_advice(...)` rather than the bare in-module call. That
/// is not stylistic: guard rule E3's io-payload gate accepts only a string
/// literal or a call whose text is literally `detail::<name>(...)` (its
/// synthetic field name `<io::Error payload>` is deliberately not a valid
/// identifier, so the "same name" re-wrap arm every other gated field can
/// use is structurally unreachable here — see `IO_PAYLOAD_FIELD`'s docstring
/// in `scripts/payload_guard/rules/e3.py`). This file IS the `detail`
/// module, so an unqualified call has no `detail::` text in front of it and
/// would deny under the guard's own real scan (verified by execution) —
/// self-qualifying is the only shape that is both correct Rust and a
/// sanctioned construction site.
pub(crate) fn io_gated_with_path_and_advice(
    kind: std::io::ErrorKind,
    path: &Path,
    advice: &'static str,
    e: &impl GatedDetail,
) -> std::io::Error {
    std::io::Error::new(
        kind,
        crate::error::detail::gated_with_path_and_advice(e, path, advice),
    )
}

// Sealing impls (#496), one per `GatedDetail` impl above. Kept as a block so
// adding a `GatedDetail` impl without a matching `Sealed` impl is a compile
// error that points here, and so the reviewed allowlist above stays readable
// as a single list.
impl private::Sealed for secretary_core::vault::VaultError {}
impl private::Sealed for secretary_core::vault::block::BlockError {}
impl private::Sealed for secretary_core::unlock::UnlockError {}
impl private::Sealed for secretary_core::unlock::mnemonic::MnemonicError {}
impl private::Sealed for secretary_core::unlock::vault_toml::VaultTomlError {}
impl private::Sealed for secretary_core::identity::card::CardError {}
impl private::Sealed for secretary_core::crypto::sig::SigError {}
impl private::Sealed for secretary_core::sync::SyncError {}
impl private::Sealed for crate::vault::manifest::ReplaceManifestError {}
impl private::Sealed for crate::settings::parse::SettingsParseError {}
impl private::Sealed for std::io::Error {}
impl private::Sealed for std::num::ParseIntError {}
impl private::Sealed for std::str::ParseBoolError {}
impl private::Sealed for secretary_cli::state::StateError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gated_renders_display() {
        let e = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        assert_eq!(gated(&e).as_str(), "gone");
    }

    #[test]
    fn gated_with_context_prefixes() {
        let e = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        assert_eq!(
            gated_with_context("read foo", &e).as_str(),
            "read foo: gone"
        );
    }

    #[test]
    fn gated_with_path_appends_disclosed_path() {
        let e = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let msg = gated_with_path(&e, std::path::Path::new("/tmp/state/x.state.cbor"));
        assert_eq!(
            msg.as_str(),
            "gone; state file path: /tmp/state/x.state.cbor"
        );
    }

    #[test]
    fn gated_with_path_and_advice_puts_the_advice_last() {
        // The ORDER is the whole point of this constructor (#496): the
        // source error first, then the path it refers to, then the advice
        // that talks about that path. A regression here reads as
        // "…must be fixed instead: No such file or directory".
        let e = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let msg = gated_with_path_and_advice(
            &e,
            std::path::Path::new("/tmp/state/x.state.cbor"),
            "if that file exists, deleting it resets this device's rollback history",
        );
        assert_eq!(
            msg.as_str(),
            "gone; state file path: /tmp/state/x.state.cbor; if that file \
             exists, deleting it resets this device's rollback history"
        );
        // Belt and braces: the advice must not PRECEDE the source error.
        let msg = msg.as_str();
        assert!(msg.find("gone").unwrap() < msg.find("if that file exists").unwrap());
    }

    #[test]
    fn io_gated_with_path_and_advice_renders_display_path_then_advice() {
        let inner = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let e = io_gated_with_path_and_advice(
            std::io::ErrorKind::InvalidData,
            std::path::Path::new("/tmp/state/x.state.cbor"),
            "then retry the repair",
            &inner,
        );
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            e.to_string(),
            "gone; state file path: /tmp/state/x.state.cbor; then retry the repair"
        );
    }

    #[test]
    fn uuid_renderers() {
        let uuid = [0xABu8; 16];
        assert_eq!(uuid_hex(&uuid).as_str(), "ab".repeat(16));
        assert_eq!(fingerprint_hex(&uuid).as_str(), "ab".repeat(16));
        assert_eq!(
            uuid_hyphenated(&[
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
                0xFF, 0x00
            ])
            .as_str(),
            "11223344-5566-7788-99aa-bbccddeeff00"
        );
    }

    #[test]
    fn uuid_composites() {
        let e = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let uuid = [0x01u8; 16];
        assert_eq!(
            gated_for_uuid("block file missing for", &uuid, &e).as_str(),
            format!("block file missing for {}: gone", "01".repeat(16))
        );
        assert_eq!(
            literal_for_uuid("trash entry has no matching file for", &uuid).as_str(),
            format!("trash entry has no matching file for {}", "01".repeat(16))
        );
    }

    #[test]
    fn counted_renders_index() {
        assert_eq!(
            counted("unknown settings field ignored; field index", 3).as_str(),
            "unknown settings field ignored; field index: 3"
        );
    }

    #[test]
    fn literal_renders_the_fixed_sentence() {
        assert_eq!(
            literal("handle has been closed").as_str(),
            "handle has been closed"
        );
    }

    // `Detail`'s own behaviour, built through `for_test` rather than a
    // sanctioned constructor: the property under test is that the type has no
    // construction path outside `detail.rs`, and `for_test` is the only way in
    // from a test. Ungated by `feature = "test-support"` since #500 Task 3 —
    // the `cfg(all(test, not(feature)))` counterpart means `for_test` now
    // resolves in BOTH bridge test configurations, so gating this test would
    // silently skip it in the commoner one (plain `cargo test -p
    // secretary-ffi-bridge`).
    #[test]
    fn detail_renders_borrows_and_unwraps() {
        let runtime = String::from("built at runtime");
        let d = Detail::for_test(&runtime);
        assert_eq!(d.as_str(), "built at runtime");
        assert_eq!(format!("{d}"), "built at runtime");
        assert_eq!(d.clone().into_string(), "built at runtime");
    }
}
