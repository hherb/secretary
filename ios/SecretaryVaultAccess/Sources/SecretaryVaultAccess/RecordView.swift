import Foundation

/// A revealed (decrypted) field value. Equatable for test assertions; holds
/// plaintext, so callers must drop it promptly (see `VaultBrowseViewModel`).
public enum RevealedValue: Equatable {
    case text(String)
    case bytes([UInt8])
}

/// One field of a record. Metadata (name, kind) is non-secret. `reveal`
/// materializes the plaintext ON DEMAND only — the real adapter wires it to the
/// FFI `expose_text`/`expose_bytes`, so plaintext is never eagerly decrypted.
/// Not `Equatable` (it holds a closure); assert on `name`/`kind`/`reveal()`.
/// `reveal` is `@Sendable` because the browse VM runs it off the main actor
/// (#933): the real closure reads the session's retained block handle.
public struct FieldView {
    public enum Kind: Equatable, Sendable { case text, bytes }
    public let name: String
    public let kind: Kind
    public let reveal: @Sendable () throws -> RevealedValue

    public init(name: String, kind: Kind, reveal: @escaping @Sendable () throws -> RevealedValue) {
        self.name = name
        self.kind = kind
        self.reveal = reveal
    }
}

/// One decrypted record. Field metadata is exposed; plaintext stays behind
/// `FieldView.reveal`. `tombstone` is true for a soft-deleted record (the Rust
/// `read_block` gate withholds deleted records unless `includeDeleted` is set, so
/// a `RecordView` with `tombstone == true` only appears when "Show deleted" is on).
public struct RecordView {
    public let uuid: [UInt8]
    public let type: String
    public let tags: [String]
    public let fields: [FieldView]
    public let tombstone: Bool

    public init(uuid: [UInt8], type: String, tags: [String], fields: [FieldView],
                tombstone: Bool = false) {
        self.uuid = uuid
        self.type = type
        self.tags = tags
        self.fields = fields
        self.tombstone = tombstone
    }

    public var uuidHex: String { uuid.map { String(format: "%02x", $0) }.joined() }
}
