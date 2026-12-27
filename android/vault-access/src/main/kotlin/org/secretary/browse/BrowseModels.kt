package org.secretary.browse

/**
 * Metadata for one vault block (no records decrypted). Holds the raw 16-byte [uuid] because the
 * session needs it to call `read_block`; [uuidHex] is the string identity for UI keys.
 *
 * NOT a data class: a data class over a [ByteArray] gives referential equals/hashCode. Treat
 * [uuidHex] as identity. Mirror of iOS `BlockSummary`.
 */
class BlockSummaryView(
    val uuid: ByteArray,
    val name: String,
    val createdAtMs: ULong,
    val lastModifiedMs: ULong,
) {
    val uuidHex: String get() = hexOfBytes(uuid)

    /**
     * True for the app's internal settings block, which must not be listed as a user block:
     * renaming, sharing or trashing it would damage app state. Matched by UUID, not name, so a
     * user block that carries the reserved name stays visible. A successor settings block has
     * another UUID, so it is listed (#1019).
     */
    val isAppSettingsBlock: Boolean get() = uuidHex == APP_SETTINGS_BLOCK_UUID_HEX
}

/**
 * [BlockSummaryView.uuidHex] of the block the app keeps its own synced settings in: the first 16
 * bytes of SHA-256 of the block name `__secretary_app_settings__`, as the bridge derives it. uniffi
 * does not expose it, so it is repeated here (#822); the desktop twin is
 * `desktop/src-tauri/src/constants.rs`.
 */
const val APP_SETTINGS_BLOCK_UUID_HEX = "04fcc7aa05345f631e7f1ce2db78ba9a"

/**
 * View of one record. Metadata (type/tags/timestamps/tombstone) is non-secret. Each [RevealableField]
 * carries the field NAME (metadata) plus an on-demand `reveal` lambda — plaintext is materialized
 * only when the user taps (slice 8). [fieldNames] is a computed convenience over [fields] so render
 * helpers stay unchanged. Mirror of iOS `RecordView` (whose `fields` carry the reveal closures).
 *
 * Stays a data class: a reload returns the SAME RevealableField instances from the fake, so
 * structural equality over [fields] (referential on each closure-bearing field) still holds in tests.
 */
data class RecordSummaryView(
    val uuidHex: String,
    val type: String,
    val tags: List<String>,
    val createdAtMs: ULong,
    val lastModMs: ULong,
    val tombstone: Boolean,
    val fields: List<RevealableField>,
) {
    /** Field names in iteration order — metadata only (derived from [fields]). */
    val fieldNames: List<String> get() = fields.map { it.name }
}
