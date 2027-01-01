# 6. Recovery and troubleshooting

## If you forget your master password

Unlock with your **24-word recovery phrase** on iOS or Android (choose
"Recovery phrase" on the unlock screen and type the words in order, separated
by spaces). The desktop app cannot unlock with the recovery phrase yet, and
neither can the native macOS app.

None of the apps can **change** the master password yet. If you have lost the
password, you can keep opening the vault with the recovery phrase on iOS or
Android. Biometric unlock can only be turned on after a **password** unlock, so
it is not a way around a lost password. If you have lost both the password and
the recovery phrase, nobody can open the vault.

## If you lose a device

The vault files on a lost device are encrypted. Opening them needs your
password, your recovery phrase, or a biometric check on that device if you
turned biometric unlock on there. Sign the lost device out of your cloud storage
account so that it stops receiving the vault folder. "Forget This Device" works
only on the device itself; there is no way yet to remove another device's
biometric enrolment from a different device.

## "This vault has an interrupted write. Repair now?"

If the app, the computer or the sync service stopped in the middle of saving,
the vault index and a block file can disagree. The **desktop app** offers
**Repair now**. Repair first checks what it would change and only adopts a
block if its signature is valid and it is not older than the version the
index knows.

If the interrupted write was a **share**, repair asks before going further:
"An interrupted share was found", listing the block, the contact and the
contact's card fingerprint. **Cancel** is the default and leaves the vault
unchanged. Choose **Grant access and repair** only if you recognise the
contact and meant to share that block with them.

"Repair was refused — This needs manual review" means repair found something
it will not fix automatically (for example a file that looks like an old copy
put back on purpose). Nothing was changed. Keep the folder as it is and report
it.

The mobile apps and the native macOS app do not offer repair; open the vault on
the desktop app.

## Common messages

| Message | What it means | What to do |
|---|---|---|
| Wrong password, or the vault is damaged | The password is wrong, or a file is damaged. The two are deliberately not told apart. | Check the password (keyboard layout, Caps Lock). Try the recovery phrase on iOS / Android. |
| Invalid recovery phrase | A word is not in the word list, or the words are in the wrong order. | Check each word against your paper copy. |
| This folder doesn't contain a vault / Not a vault | The picked folder has no `vault.toml`. | Pick the vault folder itself, not its parent or a subfolder. |
| This vault looks older than expected | See [chapter 4](04-sync.md#this-vault-looks-older-than-expected). | |
| The sync record on this device is damaged | See [chapter 4](04-sync.md#the-sync-record-on-this-device-is-damaged). | |
| Some vault files are still syncing | Your sync service has not finished downloading. | Wait, then try again. |
| The vault changed on another device | Your change was not saved so as not to overwrite another device's change. | Sync (or **Reload** on the macOS app), then make the change again. |
| Couldn't enable biometric unlock | Enrolment failed, often because no fingerprint or face is set up on the device. | Set one up in the system settings and try again. Unlocking still worked. |
| Vault unavailable (iOS / Android) | The remembered folder cannot be reached, for example after the cloud app signed out. | **Reconnect folder** / **Select a vault…**. |

## Keeping your vault safe

- Keep the recovery phrase on paper, somewhere private, and never in the
  same cloud folder as the vault.
- Use a full-disk-encrypted device, and lock the vault when you step away.
  [Hardening security when needed](../hardening-security.md) covers swap files,
  hibernation and other OS-level details.
- Remember that your cloud storage provider can see how many files the vault
  has, their sizes and when they change, but not names or contents.

## Reporting a problem

Report bugs at <https://github.com/hherb/secretary/issues>. Never include your
password, recovery phrase, revealed secrets, or vault files in a report.
