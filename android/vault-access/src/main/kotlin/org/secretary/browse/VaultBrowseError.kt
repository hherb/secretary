package org.secretary.browse

import org.secretary.diagnostics.SecretFreeThrowable

/** The user-facing copy for [VaultBrowseError.VaultChangedOnDisk]. A `const` so a banner renders it
 *  directly rather than reading a throwable's `message` (log-hygiene rule B1, #472). */
const val VAULT_CHANGED_ON_DISK_MESSAGE =
    "This vault changed on another device since you opened it. Sync, then try again."

/**
 * Errors raised by the vault open/browse surface. Throwable (mirrors [org.secretary.sync.VaultSyncError])
 * so the coordinator can `catch (e: VaultBrowseError)`. Deliberately SEPARATE from `VaultSyncError`:
 * the open/read FFI returns a different `VaultException` arm set; folding them would misattribute errors.
 *
 * [WrongPasswordOrCorrupt] is intentionally conflated (wrong password vs. corruption) per the threat
 * model's anti-oracle rule (§13). Do NOT split it.
 */
sealed class VaultBrowseError(message: String? = null) : Exception(message), SecretFreeThrowable {
    /**
     * Secret-free rendering for logcat (#472). One arm is redacted AT SOURCE.
     *
     * PAYLOAD-ORIGIN AUDIT — each `render` verdict below is a security claim,
     * established by tracing the payload to its construction site. An arm whose
     * origin cannot be established is redacted, not assumed safe.
     *
     * REDACTED:
     * - [InvalidArgument]: Kotlin-side. `RecordEditModel` interpolates a
     *   decrypted record field name (`"field '<name>' is not valid hex"`,
     *   `"duplicate field name: <name>"`). Redacted regardless of which site
     *   renders it — do NOT rely on catch-arm ordering to keep it out of a log.
     *   This is NOT covered by the #474 guarantee below: its payload is
     *   Kotlin-authored, not `core`-authored, a different class entirely. No
     *   issue tracks that payload class itself; #476 tracks the separate
     *   question of these carried diagnostics being rendered as on-screen
     *   copy.
     *
     * RENDERED IN FULL, with the evidence:
     * - [CorruptVault] / [SaveCryptoFailure]: as of #474, every plaintext-bearing
     *   `core` error payload is data-free BY CONSTRUCTION rather than by review —
     *   it carries a `&'static str` hint plus an ordinal, never interpolated
     *   runtime content. `RecordError::DuplicateKey`'s decrypted CBOR field name
     *   (the original leak, `core/src/vault/record.rs`) is gone: the `ciborium`
     *   codec message it came from is discarded at the boundary in
     *   `core/src/cbor.rs`, which classifies the failure into a fieldless
     *   `CborErrorKind` instead of stringifying it. `scripts/check-error-payload-
     *   hygiene.py` fails CI if a future `core` variant reintroduces a runtime
     *   `String` into an `#[error(...)]` message, so this is enforced, not just
     *   claimed. The precise guard invariant is "data-free by construction OR a
     *   reviewed allowlist exception": a malformed `vault.toml` still renders
     *   the `toml` crate's parse message into `CorruptVault`, and a filesystem
     *   `io::Error` its path + errno — both deliberate
     *   `scripts/error-payload-hygiene-allowlist.txt` entries, since `vault.toml`
     *   is cleartext on disk (vault-format §2) and an `io::Error` path is
     *   content an attacker with folder access already has. Neither is vault
     *   plaintext, a password, a mnemonic, or key bytes; what is structurally
     *   impossible is a NEW runtime `String` slipping in unreviewed. Both arms
     *   are therefore no longer redacted here.
     *   As of #480, the bridge half is guard-owned too: both arms' `detail` is
     *   constructible in `ffi/secretary-ffi-bridge` only as a fixed literal or
     *   a call into `error/detail.rs` (rules E2/E3/E4, CI-enforced) — a
     *   hand-rolled `format!` into either field now fails in the Rust author's
     *   own PR, so both halves of the string are structurally gated, not just
     *   the `core` half. Three residuals are documented guard LIMITS rather
     *   than silent gaps: an `io::Error` minted from a runtime string and
     *   folded through `core`'s `VaultError::Io` before reaching a gated field
     *   is not itself construction-site-checked (#487); three syntactic
     *   re-wrap shapes (local binding plus shorthand, `detail: detail`, or a
     *   post-construction assignment) would need dataflow analysis to catch
     *   (#488); and the already-gated bridge string still crosses the
     *   UNSCANNED `ffi/secretary-ffi-uniffi` wrapper verbatim
     *   (`errors/vault.rs:166,170` copy `CorruptVault`/`SaveCryptoFailure`'s
     *   `detail` through unchanged) — safe today because it is a pure
     *   pass-through, not a new producer, but not itself CI-checked (#486).
     *   See `scripts/check-error-payload-hygiene.py` for the full rule set.
     * - [InvalidRecoveryPhrase]: `MnemonicError` Display emits a word INDEX
     *   (`core/src/unlock/mnemonic.rs:54`), a word count (`:46`), or the fixed
     *   `"BIP-39 checksum failed"` (`:59`) — never the word itself.
     * - [FolderInvalid]: a fixed io-context phrase plus `std::io::Error`,
     *   built via the `detail::gated` constructors (#480) — a filesystem path
     *   plus an errno. The threat model already treats paths as disclosed.
     * - [DeviceUuidMismatch]: device UUIDs, a public per-device fingerprint.
     * - [BlockNotFound] / [RecordNotFound]: hex-encoded UUIDs. The
     *   `BlockNotInTrash` / `BlockPurged` folds also render hex, via
     *   `detail::uuid_hex` (#480, `ffi/.../purge/orchestration.rs:154`), so
     *   no block NAME reaches them.
     * - [ReauthFailed]: built Android-side at the biometric gate from fixed
     *   labels.
     * - [SyncStateUnusable]: the bridge's `SyncStateCorrupt` detail, gated in Rust
     *   like `CorruptVault`'s (sync-state metadata only), or a fixed literal.
     * - [SyncFailed]: gated at construction — its one producer
     *   (`BrowseMapping.kt`) passes `diagnosticDetail` output, never the raw
     *   Rust `detail`.
     * - [Failed]: gated at construction — every producer passes `diagnosticDetail`
     *   output, a fixed Kotlin string literal, or both (never raw Rust/JDK content).
     *   Ten producers: four gated (`BrowseMapping.kt:58, RecordEditModel.kt:117,162,
     *   VaultBrowseModel.kt:113`); five literals (`UniffiVaultOpenPort.kt:111,298,309,437,
     *   UniffiVaultDeviceSlotPort.kt:34`); one hybrid, fixed prefix plus `diagnosticDetail`
     *   (`UniffiVaultOpenPort.kt:313`). Scoped to `VaultBrowseError.Failed` ONLY.
     *   [org.secretary.sync.VaultSyncError] has its own arm of the same name
     *   ([org.secretary.sync.VaultSyncError.Failed]) that this verdict does NOT
     *   cover: one of ITS two Kotlin-side producers is a raw pass-through of the
     *   Rust `detail` string rather than a `diagnosticDetail`/literal wrap — safe
     *   as of #480 because the Rust side is gated at construction (rules
     *   E2/E3/E4), not because it follows this class's own Kotlin-side
     *   convention. See that class's own payload-origin audit; a shared arm name
     *   across two sealed types is not a shared verdict.
     */
    override val diagnosticDescription: String
        get() = when (this) {
            is InvalidArgument -> "InvalidArgument(<redacted>)"
            else -> toString()
        }

    /** Open failed: wrong password OR corrupt vault. Conflated on purpose (§13). */
    data object WrongPasswordOrCorrupt : VaultBrowseError()

    /** Recovery open failed: wrong phrase OR corrupt vault. Conflated on purpose (§13). */
    data object WrongRecoveryOrCorrupt : VaultBrowseError()

    /** The recovery phrase was malformed (bad word / wrong length / invalid UTF-8) — a format
     *  error, distinct from the conflated [WrongRecoveryOrCorrupt]. Safe to surface to the user. */
    data class InvalidRecoveryPhrase(val detail: String) : VaultBrowseError(detail)

    /** Device-secret open failed: wrong device secret OR corrupt wrap/vault. Conflated on purpose (§13). */
    data object WrongDeviceSecretOrCorrupt : VaultBrowseError()

    /** No `devices/<uuid>.wrap` slot for the requested device UUID (benign "no such device"). */
    data object DeviceSlotNotFound : VaultBrowseError()

    /** The wrap file's header device_uuid ≠ the lookup UUID (§3a relabel-integrity check). A
     *  structural-integrity signal, safe to surface. */
    data class DeviceUuidMismatch(val detail: String) : VaultBrowseError(detail)

    /** The opened folder is a different vault than expected. */
    data object VaultMismatch : VaultBrowseError()

    /** The vault on disk is structurally corrupt. */
    data class CorruptVault(val detail: String) : VaultBrowseError(detail)

    /** The vault changed on disk since it was opened; the write was refused. Sync, then retry. */
    data object VaultChangedOnDisk : VaultBrowseError(VAULT_CHANGED_ON_DISK_MESSAGE)

    /**
     * The open was refused because this device's saved sync baseline is newer than the vault on
     * disk (§10, #746): a restored backup, or a storage provider serving an old copy. A password
     * open can recover via [VaultOpenPort.resetSyncStateAndOpenWithPassword] after the user
     * confirms; never automatically. Fieldless, so it carries no payload to redact.
     */
    data object RollbackDetected : VaultBrowseError()

    /**
     * The open was refused because this device's saved sync baseline cannot be used (damaged,
     * unreadable, or for another vault), so the rollback check could not run (#753). Same recovery as
     * [RollbackDetected]. [detail] is the reason, for the log only: the reset replaces the file, the
     * only other evidence.
     */
    data class SyncStateUnusable(val detail: String) : VaultBrowseError(detail)

    /** Another sync of this vault holds its per-vault lock on this device, so the operation
     *  (typically the rollback reset, #755) was refused. Retry once it has finished. Fieldless. */
    data object SyncInProgress : VaultBrowseError()

    /** This device's sync record for the vault could not be written (no sync-state dir, or a failed
     *  write), so the operation was refused (#755). [detail] is `diagnosticDetail` output, as for
     *  [Failed]. */
    data class SyncFailed(val detail: String) : VaultBrowseError(detail)

    /** The supplied folder path is not a readable vault folder. */
    data class FolderInvalid(val detail: String) : VaultBrowseError(detail)

    /** No block with the requested UUID exists in the manifest. */
    data class BlockNotFound(val uuidHex: String) : VaultBrowseError(uuidHex)

    /** A caller argument was malformed (e.g. wrong-length UUID). */
    data class InvalidArgument(val detail: String) : VaultBrowseError(detail)

    /** A write targeted a record that does not exist in the requested state (e.g. a peer already
     *  deleted it). Surfaced by tombstone/resurrect/edit. */
    data class RecordNotFound(val uuidHex: String) : VaultBrowseError(uuidHex)

    /** The save tail (atomic manifest + block rewrite) failed during a write. */
    data class SaveCryptoFailure(val detail: String) : VaultBrowseError(detail)

    /** A mutating write was refused because the biometric presence proof failed (lockout / hardware
     *  unavailable / not-a-match). Distinct from [Failed]; safe to surface. A user *cancel* is NOT
     *  this — cancel aborts silently and leaves the originating dialog open. */
    data class ReauthFailed(val detail: String) : VaultBrowseError(detail)

    /** Any other open/read/write failure: the mapper's else-fold, plus the device-uuid resolve
     *  failure and the no-provider (read-only session) write attempt. */
    data class Failed(val detail: String) : VaultBrowseError(detail)
}
