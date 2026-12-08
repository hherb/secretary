//! `rule_token()` for [`RecordError`](super::record::RecordError),
//! [`BlockError`](super::block::BlockError) (#641),
//! [`CardError`](crate::identity::card::CardError) (#641) and
//! [`BundleFileError`](crate::unlock::bundle_file::BundleFileError) (#641):
//! which rule a rejecting record, block-file, contact-card or bundle-file
//! decoder is reporting, as the
//! language-neutral token `core/tests/differential_replay.rs` compares
//! against `conformance.py`.
//!
//! **Why `RuleToken` itself is not here.** It lives in
//! `vault::manifest::token`, where #634 introduced it for the manifest body,
//! and #648 owns the decision about its public home. Moving it now would break
//! its public path and every citation of it for no gain in this slice.
//!
//! **Why not in `block.rs` / `vault/record/` / `identity/card/`.**
//! `block.rs` is over 3,000 lines, which is the reason for it. `record.rs`
//! was too (3,059) until #556 made it a directory module of files under 500
//! lines; `identity/card.rs` never was — 1,588 lines at the PR #718 review,
//! and since #625 a directory module too. So those two impls sit here for a
//! different reason: consistency with `block.rs`'s placement, not size, and
//! so does `bundle_file.rs`'s (`unlock/bundle_file.rs` was 414 lines at the same
//! review). An inherent `impl` may live anywhere in the crate, so all four
//! impls sit in their own small files beside a second, independent
//! declaration of each mapping in `tests/`.

mod block;
mod bundle_file;
mod card;
mod record;

#[cfg(test)]
mod tests;
