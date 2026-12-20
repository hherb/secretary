# Secretary user guide

This guide explains how to use the Secretary apps as they are **today
(December 2026)**. It is written for people who want to keep passwords, API
keys, recovery codes and private notes in Secretary, not for developers. If you
want to know how the cryptography works, read the
[cryptography primer](../primer/cryptography/index.md); if you want to push
your security further than the defaults, read
[Hardening security when needed](../hardening-security.md).

> **Secretary is pre-release software.** No version has been released, there
> are no app-store or installer builds yet, and the independent security review
> that has to happen before v1.0 has not happened. The apps are built from
> source by developers and testers. Until v1.0, **keep a copy of your secrets
> somewhere else too**, and prefer a test vault over your only copy of anything
> important.

## Chapters

1. [Concepts](01-concepts.md) — vaults, blocks, records, your password, your
   recovery phrase, devices.
2. [Creating and unlocking a vault](02-create-and-unlock.md) — the create
   wizard, unlock methods, biometrics, locking, and the confirmation Secretary
   asks for before changes.
3. [Everyday use](03-everyday-use.md) — finding, revealing and copying secrets,
   adding and editing records, blocks, Trash, settings.
4. [Syncing between devices](04-sync.md) — putting a vault in a cloud folder,
   how each app syncs, resolving conflicts, the "looks older than expected"
   warning, and the `secretary-sync` command-line tool.
5. [Sharing with other people](05-sharing.md) — contact cards, sharing a block,
   revoking, and what sharing cannot undo.
6. [Recovery and troubleshooting](06-recovery-and-troubleshooting.md) — a lost
   password, an interrupted write, and the common error messages.

## Which app does what

Every app reads and writes the same vault format, so one vault can be used from
all of them. They do not all have the same features yet.

| Feature | Desktop (Tauri: macOS, Linux, Windows) | iOS | Android | macOS native (preview) |
|---|---|---|---|---|
| Create a vault | ✅ | ✅ | ✅ | — |
| Unlock with password | ✅ | ✅ | ✅ | ✅ |
| Unlock with recovery phrase | — ("coming soon") | ✅ | ✅ | — |
| Unlock with biometrics | — | ✅ Face ID | ✅ fingerprint / face | ✅ Touch ID |
| Reveal a secret | ✅ (hides after 20 s) | ✅ (hides after 30 s) | ✅ (hides after 30 s) | ✅ |
| Copy a secret | ✅ (clipboard cleared after 30 s) | — | — | ✅ (clipboard cleared after 30 s) |
| Add, edit, move, delete, restore records | ✅ | ✅ | ✅ | ✅ |
| Create and rename blocks | ✅ | ✅ | ✅ | ✅ |
| Move a whole block to Trash | ✅ | — | — | — |
| Trash: restore, delete forever, empty, retention | ✅ | ✅ | ✅ | ✅ |
| Sync with other devices | ✅ (on demand) | ✅ (at unlock and on demand) | ✅ (at unlock and on demand) | — |
| Share a block, contacts, revoke | ✅ | — | — | — |
| Repair an interrupted write | ✅ | — | — | — |
| Auto-lock | after inactivity (default 10 min) | when you leave the app | when you leave the app | when the window closes |
| Confirm before changes | password, or Touch ID on a signed Mac build | Face ID, if enabled | biometrics, if enabled | Touch ID, if enabled |

There is also a **headless sync tool**, `secretary-sync`, for keeping a vault
folder merged on a computer or server without opening an app (see
[chapter 4](04-sync.md#the-secretary-sync-command-line-tool)).

**Browser autofill is not available yet.** A browser extension and its helper
program exist for developers, but they do not fill anything into web pages.

**The native macOS app is a preview.** It will replace the desktop app on macOS
once it can do everything the desktop app does; until then use the desktop app
on a Mac if you need syncing, sharing, vault creation or the recovery phrase.

## Getting the apps

There are no downloadable builds. Each app is built from the source code:

- Desktop: [desktop/README.md](../../../desktop/README.md)
- iOS and native macOS: [ios/README.md](../../../ios/README.md) (needs a Mac with Xcode)
- Android: [android/README.md](../../../android/README.md) (64-bit ARM devices
  and emulators, Android 8.0 or newer)
- `secretary-sync`: `cargo build --release -p secretary-cli` from the
  repository root
