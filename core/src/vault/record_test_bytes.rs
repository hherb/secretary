//! Bytes shared by the record test siblings `record_order_tests` and
//! `record_walk_tests` (#671), declared once so the two cannot drift.

/// A canonical record every surgery and mutation starts from.
pub(super) const LOGIN_RECORD: &[u8] = include_bytes!("../../fuzz/seeds/record/login.cbor");

// RFC 8949 initial bytes.
pub(super) const UINT_0: u8 = 0x00;
pub(super) const MAP_1: u8 = 0xa1;
/// Simple value 23: well-formed nowhere in this format.
pub(super) const UNDEFINED: u8 = 0xf7;
