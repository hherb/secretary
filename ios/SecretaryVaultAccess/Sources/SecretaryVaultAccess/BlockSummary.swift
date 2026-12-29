import Foundation

/// Read-only metadata for one block in an opened vault's manifest. Carries no
/// secret material — block names + timestamps are plaintext in the manifest.
public struct BlockSummary: Equatable {
    /// 16-byte block UUID (raw, for passing back to `readBlock`).
    public let uuid: [UInt8]
    /// User-visible block name.
    public let name: String
    public let createdAtMs: UInt64
    public let lastModMs: UInt64
    /// True for the app's internal settings block, which must not be listed as a
    /// user block: a record put in it is lost at the next settings write (#1019).
    /// The bridge decides it by UUID, not name, so a user block that carries the
    /// reserved name stays visible.
    public let isAppSettingsBlock: Bool

    public init(uuid: [UInt8], name: String, createdAtMs: UInt64, lastModMs: UInt64,
                isAppSettingsBlock: Bool = false) {
        self.uuid = uuid
        self.name = name
        self.createdAtMs = createdAtMs
        self.lastModMs = lastModMs
        self.isAppSettingsBlock = isAppSettingsBlock
    }

    /// Lowercase hex, no dashes — stable key for UI identity + reveal maps.
    public var uuidHex: String { uuid.map { String(format: "%02x", $0) }.joined() }
}
