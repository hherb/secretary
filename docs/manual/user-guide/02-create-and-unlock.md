# 2. Creating and unlocking a vault

## Creating a vault

Every app that can create a vault uses the same three steps. The native macOS
app cannot create a vault yet; create it with the desktop app or on iOS, then
open it on the Mac.

1. **Choose where the vault lives.** Pick a folder. If you want the vault on
   more than one device, pick a folder inside a cloud drive you already use
   (see [chapter 4](04-sync.md)).
   - *Desktop:* "Choose a folder". Pick an empty folder, or pick a folder that
     is not empty and type a "Subfolder name"; the step shows "Will create: …".
   - *iOS:* "Choose parent folder…", then a "Vault name".
   - *Android:* "Choose a cloud folder", then a "Vault name".
2. **Set your password.** Type the master password twice. Desktop and iOS also
   ask for a **display name**, which is the name other people see on your
   contact card. Then tap **Create vault**. This takes a few seconds.
3. **Write down the recovery phrase.** Write the 24 words on paper, in order,
   and confirm ("I have written down my recovery phrase" / "I've written it
   down"). The desktop app has a **Copy** button for the phrase and clears the
   clipboard after 30 seconds, but paper is safer than any file.

The new vault is not opened automatically: the app returns to its unlock or
vault-selection screen, and you unlock it with the password you just chose.

> **Android:** if you created a vault in a cloud folder while offline and the
> first upload failed, the unlock screen shows "Vault created but not yet
> synced". Keep the device online and open the vault again to finish the
> upload; until then the vault exists only on that device.

## Opening an existing vault

- *Desktop:* on the Unlock screen, **Choose…** the vault folder. The most
  recently opened vault is filled in for you. If the folder is not a vault, the
  app offers **Create a vault here**.
- *iOS:* "Open existing vault…" and pick the folder. The app remembers it; next
  time just tap **Open vault**. "Choose a different vault" picks another one.
- *Android:* "Open an existing vault folder". Next time the app shows "Welcome
  back" and **Open vault**. Note that "Choose a different vault" on Android
  deletes this device's local working copy of the current vault (the copy in
  your cloud folder is not touched).
- *macOS native:* the app reopens the last vault; "Open other…" picks another.

Every app except desktop can also **Explore the demo vault**, a small sample
vault bundled with the app, so you can try things without risk.

## Unlocking

| Method | Desktop | iOS | Android | macOS native |
|---|---|---|---|---|
| Password | ✅ | ✅ | ✅ ("Unlock & Sync") | ✅ |
| 24-word recovery phrase | coming soon | ✅ | ✅ | — |
| Biometrics | — | **Unlock with Face ID** | **Unlock with biometrics** | **Unlock with Touch ID** |

A wrong password and a damaged vault give the same message ("Wrong password,
or the vault is damaged") on purpose: telling them apart would help an
attacker.

### Turning on biometric unlock

On iOS, Android and the native macOS app, tick **Remember this device with
Face ID** (or "…with biometrics", "Remember this Mac with Touch ID") before you
unlock with your password. After a successful unlock the device is enrolled,
and the next time the biometric button appears. If enrolment fails, the app
says so and you can try again later; the vault is unlocked either way.

To turn it off: on iOS and macOS, **Settings → Forget This Device / Forget This
Mac**; on Android, **Device settings → Disable biometric unlock**. On Android
you can also enable it later from **Device settings → Enable biometric
unlock**, which asks for the vault password.

Enrolment is per vault and per device. Adding a new fingerprint or face to the
phone may invalidate it on Android, in which case you unlock with your password
and enrol again.

## Locking

- **Desktop:** the **Lock** button, or automatically after a period without
  mouse or keyboard activity (default 10 minutes; change it in **Settings →
  Auto-lock after**, 1 minute to 24 hours). The desktop app does not lock when
  the computer sleeps or the window closes, so lock it yourself when you walk
  away.
- **iOS and Android:** the vault locks as soon as you leave the app. Revealed
  values are hidden, and on iOS a blank cover hides the vault in the app
  switcher.
- **macOS native:** the **Lock** button, or closing the window. Revealed values
  are hidden when the app loses focus.

## Confirming before changes

Secretary asks you to confirm who you are before it changes the vault: saving,
deleting, restoring or moving a record, block changes, Trash actions, syncing,
and (on desktop) sharing, revoking and contact changes. After you confirm, more
changes within a **grace window** (default 2 minutes, 0–60 minutes in
Settings) go through without asking again. Unlocking starts the window.

- **Desktop:** asks for your password ("Confirm with your password"). On a Mac,
  a signed build asks for Touch ID first and falls back to the password. You
  can turn the check off with **Settings → Require password before edits**;
  turning protection down (longer auto-lock, wider grace window, check off)
  itself asks you to confirm first.
- **iOS, Android, macOS native:** asks for Face ID, fingerprint or Touch ID,
  but only on a device where biometric unlock is turned on. Without it, changes
  are not confirmed separately.

Set the grace window to 0 minutes if you want to be asked every time.
