# android/

Native Kotlin / Jetpack Compose Android client for Secretary (Sub-project D.3,
[ADR 0008](../docs/adr/0008-native-mobile-via-uniffi.md); the sync adapters are
Sub-project C.3). It consumes `secretary-core` through the uniffi bindings in
`ffi/secretary-ffi-uniffi/`. End-user instructions:
[docs/manual/user-guide/](../docs/manual/user-guide/index.md).

## Status (2026-12-18)

Usable end to end on a device or emulator: choose a vault folder through the
system file picker (a cloud-drive folder works, see below) or explore the demo
vault; **create** a vault (3-step wizard with the 24-word recovery phrase);
unlock by **password**, **recovery phrase** or **biometrics** ("Remember this
device with biometrics"); browse blocks / records with **Reveal** (auto-hides
after 30 s); **add / edit / move / delete / restore** records, **create /
rename** blocks; **Trash** (restore, delete forever, empty, retention);
**Vault settings** (trash retention days, re-auth grace minutes) and **Device
settings** (enable / disable biometric unlock); **sync** (runs after every
unlock, badge, "Sync now", conflict sheet with "Keep mine" / "Accept delete");
biometric re-auth before writes inside a grace window; a user-confirmed "Reset
and open" when an open is refused as a possible rollback (#746). Leaving the
app locks the vault.

Not yet: copy to clipboard, automatic sync on a folder change (the folder is
watched and the badge shows "Changes detected", #731), sharing / contacts,
Android AutoFill Service, translations (labels are hard-coded in Compose),
native-library builds other than `arm64-v8a`, Play Store packaging.
`minSdk 26` (Android 8.0), `targetSdk` / `compileSdk 36`.

## Gradle modules

| Module | Kind | Holds |
|---|---|---|
| `:vault-access` | pure `kotlin("jvm")`, host-tested | view models and models, `SyncCoordinator`, the write re-auth gate, the cloud working-copy mirror, `RetryingCloudFolderPort`. No Android, FFI or UI code. |
| `:kit` | Android library | the uniffi adapters (`UniffiVaultSyncPort` and friends), the Keystore device-secret enclave, SAF folder access, the `FileObserver` watcher, the `arm64-v8a` `.so` (cross-built with `cargo ndk` only when packaging, never for host tests). |
| `:sync-ui` | Compose library | sync badge, sync screen, conflict-resolution sheet, sync view model. |
| `:browse-ui` | Compose library | browse screen, record edit form, block dialogs, Trash and Vault settings screens. |
| `:app` | application | routing (`AppRoot`), vault selection, create wizard, unlock, device settings, cloud open, biometric prompt. |

## Build and test

```bash
cd android
./gradlew :vault-access:test testDebugUnitTest   # every module's host tests (what CI runs; needs cargo, no NDK or cargo-ndk)
./gradlew :app:assembleDebug        # needs the Android SDK + NDK, cargo-ndk and the aarch64-linux-android Rust target
bash scripts/check-log-hygiene.sh --self-test && bash scripts/check-log-hygiene.sh   # #472 logcat guard
```

Instrumented (`connectedAndroidTest`) suites stage `golden_vault_001` from
`core/tests/data/` into the androidTest assets; run them on an arm64 emulator or
device. Logging goes through `SecretaryLog` only (see CLAUDE.md, "Kotlin log
hygiene").

## Cloud vault storage (SAF providers)

A cloud vault lives in a folder the user picks through the Android system file picker (Storage
Access Framework). Any provider that exposes a `DocumentsProvider` works, but consistency guarantees
vary:

- **Supported / tested:** the on-device test provider and local document trees — strongly consistent.
- **Best-effort (eventually-consistent):** Google Drive and similar cloud providers cache directory
  listings and defer writes, so a create/sync can fail on the first attempt and succeed on retry.
  `RetryingCloudFolderPort` (vault-access) wraps the SAF port with bounded retry-with-backoff plus a
  read-back verify on every write, which makes these providers usable at the cost of a slower first
  write. See [#330](https://github.com/hherb/secretary/issues/330).

A native provider SDK path (e.g. Dropbox OAuth) — strongly consistent, but pulling a third-party SDK
into the secrets process — is tracked separately as an additive `CloudFolderPort` implementation in
[#334](https://github.com/hherb/secretary/issues/334).
