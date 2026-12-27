package org.secretary.browse

/**
 * Banner text for [VaultBrowseError.InvalidArgument]: a write the app or the core refused (a blank
 * block name, a move onto the source block), not a failed read (#1017). Fixed text on purpose: the
 * error's `detail` can interpolate a decrypted field name, so it is never rendered.
 */
const val INVALID_ARGUMENT_MESSAGE = "That change can't be made. Check what you entered and try again."

/**
 * User-facing text for a browse-screen [error]. Pure and host-tested, like [settingsErrorMessage],
 * so the wording is verifiable without an instrumented render.
 */
fun browseErrorMessage(error: VaultBrowseError): String = when (error) {
    is VaultBrowseError.ReauthFailed -> "Couldn't authorize the change: ${error.detail}"
    // A retry fails until the session is refreshed, so say how (#101).
    is VaultBrowseError.VaultChangedOnDisk -> VAULT_CHANGED_ON_DISK_MESSAGE
    is VaultBrowseError.InvalidArgument -> INVALID_ARGUMENT_MESSAGE
    else -> "Couldn't read the vault: ${error::class.simpleName}"
}
