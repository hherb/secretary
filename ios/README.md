# ios/

Native Apple clients for Secretary: the iOS app (Sub-project D.3, per
[ADR 0008](../docs/adr/0008-native-mobile-via-uniffi.md)) and the native macOS
app (D.5, per [ADR 0011](../docs/adr/0011-macos-native-swiftui.md)), both Swift
apps consuming `secretary-core` through the `ffi/secretary-ffi-uniffi` bindings.
End-user instructions: [docs/manual/user-guide/](../docs/manual/user-guide/index.md).

## Status (2026-12-18)

Two apps live here, sharing the same Swift packages:

- **`SecretaryApp/` — iOS.** Usable end to end: choose a vault folder (remembered
  across launches) or explore the bundled demo vault; **create** a vault (3-step
  wizard with the 24-word recovery phrase); unlock by **password**, **recovery
  phrase** or **Face ID** ("Remember this device with Face ID" enrolls at
  unlock); browse blocks / records with tap-to-**Reveal** (auto-hides after 30 s,
  and on backgrounding); **add / edit / move / delete / restore** records,
  **create / rename** blocks; a **Trash** screen (restore, delete forever, empty
  trash, run retention); a **Settings** screen (trash retention days, re-auth
  grace minutes, "Forget This Device"); **sync** (badge, sync at unlock, "Sync
  now", conflict sheet with "Keep mine" / "Accept delete"); Face ID re-auth
  before writes inside a grace window; a user-confirmed **"Reset and open"** when
  an open is refused as a possible rollback (#746) or because this device's sync
  record cannot be used (#753).
  Not yet: copy to clipboard, automatic sync on a folder change (the folder is
  watched and the badge shows "Changes detected", #731), trashing a whole block,
  sharing / contacts, App Store packaging.
- **`SecretaryMacApp/` — native macOS (D.5, [ADR 0011](../docs/adr/0011-macos-native-swiftui.md)).**
  Opens a remembered vault (or the demo), unlocks by password or **Touch ID**,
  three-column browser with Reveal and **Copy** (clipboard cleared after 30 s,
  marked transient for clipboard managers), record + block editing, Trash and
  Settings sheets. Not yet: sync (a refused write offers **Reload** instead),
  recovery-phrase unlock, the create wizard, sharing / contacts, notarization.
  Per ADR 0011 the Tauri desktop app stays the macOS client until this one
  reaches parity.

The per-slice history (D.3 slice 1, B.3 Secure-Enclave unlock, #202's on-device
Face ID proof, vault selection, CRUD, sync slices C.3 1–3, D.5.1–D.5.5) is in
[ROADMAP.md](../ROADMAP.md) and [docs/handoffs/](../docs/handoffs/).

## Layout

- `scripts/build-xcframework.sh` — cross-compiles the uniffi staticlib for the
  three iOS triples, generates the Swift bindings, and assembles
  `Secretary.xcframework` (device + simulator). Also stages `golden_vault_001`
  as an SPM test resource.
- `SecretaryKit/` — a Swift Package: a `binaryTarget` for the XCFramework, a
  `SecretaryKit` library wrapping the generated `secretary.swift`, and an
  XCTest target that opens the golden vault on a simulator.
- `SecretaryDeviceUnlock/` — a pure, FFI-free Swift package: the unlock
  orchestration (`DeviceUnlockCoordinator` over three injected ports:
  `VaultDeviceSlotPort`, `DeviceSecretEnclave`, `DeviceEnrollmentMetadataStore`)
  and a typed `DeviceUnlockError`, fully covered by host `swift test`. A
  `SecretaryDeviceUnlockTesting` product provides in-memory fakes for
  integration tests.
- `SecretaryKit/Sources/SecretaryKit/DeviceUnlock/` — the iOS adapters: the
  real uniffi `UniffiVaultDeviceSlotPort`, the Secure-Enclave conformer
  `SecureEnclaveDeviceSecretStore` (non-exportable P-256 + biometric
  `SecAccessControl` + ECIES wrap), and `KeychainEnrollmentMetadataStore`. The
  SE conformer compiles and is exercised on the simulator with a fake enclave;
  real Face ID / Touch ID release was verified on an iPhone 13 Pro Max
  (#202 ✅ — see `SecretaryApp/` below).
- `SecretaryVaultAccess/` — a pure, FFI-free Swift package for unlock + browse +
  selection: ports (`VaultOpenPort`, `VaultSession`, `VaultLocationStore`), pure
  models, typed errors (`VaultAccessError`, whose `…OrCorrupt` cases preserve the
  core's anti-oracle conflation, + `VaultSelectionError`), a single-owner
  `ScopedVaultPath` (holds the security scope for the whole session, idempotent
  release), and the host-tested `UnlockViewModel` / `VaultBrowseViewModel` /
  `VaultSelectionViewModel`. A `SecretaryVaultAccessTesting` product provides
  in-memory fakes (incl. a scope-counting `FakeVaultLocationStore`). Reveal is
  on-demand only; `lock()` drops all revealed plaintext and wipes the session.
- `SecretaryKit/Sources/SecretaryKit/VaultAccess/` — the real adapters:
  `UniffiVaultOpenPort` / `UniffiVaultSession` over the projected
  `open_vault_with_password` / `open_vault_with_recovery` + `read_block`, and
  `BookmarkVaultLocationStore` (security-scoped bookmark persistence in
  `UserDefaults` + scoped access), plus simulator integration tests that open
  golden_vault_001 by password/recovery and through a resolved bookmark.
- `SecretaryVaultAccess/` also holds the sync, trash, settings and re-auth
  layers (`SecretaryVaultAccessUI`: the host-tested view models the two apps
  render, incl. `GraceWindowReauthGate` and the change-detection monitor), and
  `SecretaryKit/Sources/SecretaryKit/VaultAccess/` their uniffi adapters
  (`UniffiVaultSession+Sync/+Trash/+Settings`, `PresenterFolderWatch`,
  `SyncStateDirectory`).
- `SecretaryApp/` — the XcodeGen SwiftUI iOS app described under Status. Built
  (and the demo vault staged) via `scripts/build-app.sh`, under the **Swift 6
  language mode** — the same complete strict-concurrency bar the SwiftPM
  packages enforce (#231). The earlier device-unlock walking skeleton
  (`DeviceUnlockScreen`) is still in the tree as a reference but is not reachable
  from the app. [#202](https://github.com/hherb/secretary/issues/202) ✅ proved
  real Secure Enclave + Face ID release on an iPhone 13 Pro Max (2026-06-11).
  **Gotcha:** a bundled folder literally named `Resources/` breaks on-device
  codesign; the demo vault is staged under `Fixtures/`.
- `SecretaryMacApp/` — the XcodeGen SwiftUI macOS app (D.5). Built by
  `scripts/build-macos-app.sh` (needs the xcframework's macOS slice); real
  Touch ID release is a manual proof, see
  [`SecretaryMacApp/MANUAL-PROOF.md`](SecretaryMacApp/MANUAL-PROOF.md).
- `scripts/run-ios-tests.sh` — the acceptance entry point: builds the framework,
  runs both pure packages' host `swift test` (`SecretaryDeviceUnlock` +
  `SecretaryVaultAccess`), runs the XCTest on a simulator (`IOS_SIM` overrides
  the device; default `iPhone 16`), then builds the app (`scripts/build-app.sh`).
  Requires macOS + Xcode; the first run fetches the iOS Rust std via
  `rustup target add`.

- `scripts/run-macos-tests.sh` — the macOS acceptance entry point: host-tests
  the pure packages, builds the xcframework (incl. the macOS slice), host-tests
  SecretaryKit on macOS and compile-proves the Mac app (CI: `macos-host.yml`).
- `scripts/run-ios-tsan.sh` — the same simulator tests under Thread Sanitizer
  (CI: `ios-tsan.yml`).
- `scripts/check-public-log-hygiene.sh` — the #467 guard: every `privacy:
  .public` log line must render errors through `diagnosticDetail` (pure grep,
  runs on Linux; see CLAUDE.md).

```bash
bash ios/scripts/run-ios-tests.sh     # host swift test + simulator XCTest + iOS app build
bash ios/scripts/run-macos-tests.sh   # macOS host tests + macOS app build
bash ios/scripts/check-public-log-hygiene.sh --self-test && bash ios/scripts/check-public-log-hygiene.sh
```

The XCFramework, generated `secretary.swift`, and staged fixtures are
build artifacts (gitignored) — rebuild them with the script.
