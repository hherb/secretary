package org.secretary.browse

/**
 * Banner text for [VaultBrowseError.InvalidArgument]: an argument the app or the FFI binding refused
 * (a blank block name, a move onto the source block). On this screen that is a refused write, not a
 * failed read (#1017). Fixed text on purpose: the error's `detail` can interpolate a decrypted field
 * name, so this banner never renders it.
 */
const val INVALID_ARGUMENT_MESSAGE = "That change can't be made. Check what you entered and try again."

/**
 * User-facing text for a browse-screen [error]. Pure and host-tested, like [settingsErrorMessage],
 * so the wording is verifiable without an instrumented render.
 *
 * The banner's error state is set by reads and writes alike (`VaultBrowseModel.guardedWrite` puts a
 * failed delete, restore, create, rename or move there), so the fallback names neither: a failed
 * save must not read as a failed read (#1017).
 */
fun browseErrorMessage(error: VaultBrowseError): String = when (error) {
    is VaultBrowseError.ReauthFailed -> "Couldn't authorize the change: ${error.detail}"
    // A retry fails until the session is refreshed, so say how (#101).
    is VaultBrowseError.VaultChangedOnDisk -> VAULT_CHANGED_ON_DISK_MESSAGE
    is VaultBrowseError.InvalidArgument -> INVALID_ARGUMENT_MESSAGE
    else -> "Vault operation failed: ${error::class.simpleName}"
}
