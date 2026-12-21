//! A second, independent declaration of each variant→token mapping, so
//! repointing one arm in `rule_tokens/{record,block,bundle_file,card}.rs` reds a row here.

use crate::cbor::{CborErrorKind, CborFault};

mod block;
mod bundle_file;
mod card;
mod record;

/// A `CborFault` of `kind` with no offset, for the `record` and `card`
/// tables (#483).
fn fault(kind: CborErrorKind) -> CborFault {
    CborFault { kind, offset: None }
}
