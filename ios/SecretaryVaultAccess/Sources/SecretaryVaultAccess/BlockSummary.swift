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

    public init(uuid: [UInt8], name: String, createdAtMs: UInt64, lastModMs: UInt64) {
        self.uuid = uuid
        self.name = name
        self.createdAtMs = createdAtMs
        self.lastModMs = lastModMs
    }

    /// Lowercase hex, no dashes — stable key for UI identity + reveal maps.
    public var uuidHex: String { uuid.map { String(format: "%02x", $0) }.joined() }

    /// `uuidHex` of the block the app keeps its own synced settings in: the first
    /// 16 bytes of SHA-256 of the block name `__secretary_app_settings__`, as the
    /// bridge derives it. uniffi does not expose it, so it is repeated here (#822);
    /// the desktop twin is `desktop/src-tauri/src/constants.rs`.
    public static let appSettingsBlockUuidHex = "04fcc7aa05345f631e7f1ce2db78ba9a"

    /// True for the app's internal settings block, which must not be listed as a
    /// user block: renaming, sharing or trashing it would damage app state. Matched
    /// by UUID, not name, so a user block that carries the reserved name stays visible.
    /// A successor settings block has another UUID, so it is listed (#1019).
    public var isAppSettingsBlock: Bool { uuidHex == Self.appSettingsBlockUuidHex }
}
