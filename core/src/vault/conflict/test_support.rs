//! Fixtures shared by the merge-layer test files.

use std::collections::BTreeMap;

use super::super::block::{BlockPlaintext, VectorClockEntry};
use super::super::record::{Record, RecordField, RecordFieldValue};

pub(super) fn entry(d: u8, c: u64) -> VectorClockEntry {
    VectorClockEntry {
        device_uuid: [d; 16],
        counter: c,
    }
}

pub(super) fn rfield(value: RecordFieldValue, last_mod: u64, dev: u8) -> RecordField {
    RecordField {
        value,
        last_mod,
        device_uuid: [dev; 16],
        unknown: BTreeMap::new(),
    }
}

pub(super) fn rec(record_uuid: [u8; 16]) -> Record {
    Record {
        record_uuid,
        record_type: "login".to_string(),
        fields: BTreeMap::new(),
        tags: Vec::new(),
        created_at_ms: 1_000,
        last_mod_ms: 1_000,
        tombstone: false,
        tombstoned_at_ms: 0,
        unknown: BTreeMap::new(),
    }
}

pub(super) fn pt(block_uuid: [u8; 16]) -> BlockPlaintext {
    BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name: "vault".to_string(),
        schema_version: 1,
        records: Vec::new(),
        unknown: BTreeMap::new(),
    }
}
