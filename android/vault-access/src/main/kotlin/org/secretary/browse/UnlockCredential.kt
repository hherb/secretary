package org.secretary.browse

/**
 * Which secret the user supplied at the unlock screen. A single sealed type carries the credential
 * so the `when` over it is the one place that decides how to open.
 * The exhaustive match makes the recovery branch impossible to forget. Mirror of iOS
 * `UnlockViewModel.Mode { password, recovery }`.
 *
 * [secret] is the credential bytes (password UTF-8, or normalized phrase UTF-8). The caller owns
 * zeroizing it after the open returns.
 */
sealed interface UnlockCredential {
    val secret: ByteArray

    /** The master password, for an ordinary open. It never resets sync state. */
    class Password(override val secret: ByteArray) : UnlockCredential
    class Recovery(override val secret: ByteArray) : UnlockCredential
    class DeviceSecret(val deviceUuid: ByteArray, override val secret: ByteArray) : UnlockCredential

    /**
     * The master password, confirmed by the user for a rollback reset after a password open was
     * refused with [VaultBrowseError.RollbackDetected] (#746) or
     * [VaultBrowseError.SyncStateUnusable] (#753). Routes the open through
     * [VaultOpenPort.resetSyncStateAndOpenWithPassword]. A separate arm rather than a flag on
     * [Password], so an ordinary password open cannot ask for the reset (#937); the app issues one only
     * while its reset dialog is showing.
     */
    class RollbackReset(override val secret: ByteArray) : UnlockCredential
}

/**
 * Opens the vault with the supplied [credential]. Pure dispatch over [openPort] — no sync assembly,
 * no zeroize (the caller owns [credential]'s bytes). The host-testable seam for "which credential
 * routes to which open" ([openBrowseWithSync] itself is not host-testable: it calls Looper-gated
 * makeVaultSync).
 */
suspend fun openWithCredential(
    openPort: VaultOpenPort,
    vaultFolder: String,
    credential: UnlockCredential,
): VaultSession = when (credential) {
    is UnlockCredential.Password -> openPort.openWithPassword(vaultFolder, credential.secret)
    is UnlockCredential.Recovery -> openPort.openWithRecovery(vaultFolder, credential.secret)
    is UnlockCredential.DeviceSecret -> openPort.openWithDeviceSecret(vaultFolder, credential.deviceUuid, credential.secret)
    is UnlockCredential.RollbackReset -> openPort.resetSyncStateAndOpenWithPassword(vaultFolder, credential.secret)
}
