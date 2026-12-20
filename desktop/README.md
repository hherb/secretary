# desktop/

Sub-project D — the Tauri 2 desktop client for Secretary (Rust backend + Svelte/TypeScript frontend), one codebase for macOS, Linux and Windows. See [ADR-0007](../docs/adr/0007-d-row-tauri.md) for the pivot from the original NiceGUI plan. Mobile is **not** built from this directory: per [ADR-0008](../docs/adr/0008-native-mobile-via-uniffi.md) iOS and Android are native apps (`ios/`, `android/`), and per [ADR-0011](../docs/adr/0011-macos-native-swiftui.md) a native macOS app (`ios/SecretaryMacApp/`) will take over macOS once it reaches parity; until then this app is the macOS client too.

End-user instructions: [docs/manual/user-guide/](../docs/manual/user-guide/index.md).

## Status (2026-12-18)

D.1.1–D.1.17 have shipped (per-slice history in [ROADMAP.md](../ROADMAP.md)). The app can: create a vault (Folder → Credentials → Recovery wizard, 24-word phrase); unlock by **password** (the most recent vault is pre-filled); browse blocks / records with reveal (auto-hides after 20 s) and copy (clipboard cleared after 30 s, kept out of clipboard history on macOS / Windows); add / edit / move / delete / restore records; create / rename / trash blocks; Trash (restore, delete forever, empty, run retention now); **share** a block with a contact, import contact cards, export your own card, **revoke** a recipient; **sync** on demand with a conflict-resolution dialog; a user-confirmed "Reset and open" when an open is refused as a possible rollback (#746); **repair** an interrupted write, with explicit consent before any repair that would grant a contact access; auto-lock after inactivity (default 10 min); password (or, on a signed macOS build, Touch ID) re-auth before writes, inside a grace window (default 2 min).

Not yet: recovery-phrase unlock (the Unlock screen says "coming soon"), automatic sync on folder changes, automatic retention purge, lock on sleep / window close, Touch ID off macOS, password change, D.2 packaging (`.deb` / `.AppImage` / `.rpm` / `.msi`), signing and notarization. The L4 end-to-end test is manual-only ([#161](https://github.com/hherb/secretary/issues/161)).

## Layout

```
desktop/
├── package.json, pnpm-lock.yaml, vite.config.ts, svelte.config.js, tsconfig.json
├── src/                        # Frontend (Svelte + TS, runs in the WebView)
│   ├── App.svelte              # root router: Unlock / CreateVault / Vault
│   ├── routes/                 # Unlock.svelte, CreateVault.svelte, Vault.svelte
│   ├── components/             # TopBar, BlockSidebar, RecordList, FieldViewer, SyncPill,
│   │                           # ConflictResolutionDialog, SettingsDialog, RepairConsentDialog, …
│   │   └── create/ edit/ delete/ share/ contacts/   # per-feature components
│   └── lib/                    # pure TS: ipc, errors, auto_lock, writeGuard, sync, editor, constants, …
├── src-tauri/                  # Backend (Rust, in-process; consumes secretary-core + the bridge)
│   └── src/                    # main.rs, session.rs, auto_lock.rs, reveal.rs, recent_vault.rs, …
│       └── commands/           # one module per IPC surface: unlock, create, browse, edit, delete,
│                               # contacts, shared, sync, repair, retention, settings, reauth, clipboard, …
├── secretary-desktop-presence/ # the isolated macOS LocalAuthentication (Touch ID) FFI crate —
│                               # the one desktop crate allowed `unsafe` (objc2), see its Cargo.toml
├── tests/                      # Vitest unit tests for pure TS modules
└── e2e/                        # tauri-driver + WDIO end-to-end smoke (local only)
```

There is no localhost HTTP server: Tauri IPC is in-process, and secrets stay in the Rust backend (a revealed value crosses to the WebView only for the field being shown).

## Prerequisites

| Tool | Version | Install |
|---|---|---|
| Rust toolchain | Stable (per repo `rust-toolchain.toml`) | rustup |
| Node.js | LTS (≥ 20.x) | nvm/fnm/system |
| pnpm | ≥ 9.x | `npm install -g pnpm` or corepack |
| WebKitGTK (Linux) | `2.40+` | `apt install libwebkit2gtk-4.1-dev` or distro equivalent |
| `tauri-driver` (for E2E only) | latest | `cargo install tauri-driver` |

macOS needs only the first three; Linux adds webkit2gtk. Windows is not a primary target.

## Dev loop

```bash
cd desktop
pnpm install                           # installs frontend deps + tauri CLI
pnpm tauri dev                          # launches Vite dev server + Tauri window
# Frontend changes (Svelte/TS): Vite hot-reload, no restart.
# Backend changes (Rust): tauri dev auto-rebuilds + restarts (~5-10 s).
```

## macOS signed build (Touch ID)

The write re-auth Touch ID sheet (#277) is presented by `LocalAuthentication`,
which only serves interactive biometric prompts to properly signed processes.
Practical consequences, proven on hardware 2026-07-17
([#442](https://github.com/hherb/secretary/issues/442)):

- **A Developer-ID-signed release build presents the sheet.** Build one with:

  ```bash
  # Pick an identity from: security find-identity -v -p codesigning
  cd desktop
  APPLE_SIGNING_IDENTITY="Developer ID Application: <name> (<team>)" pnpm tauri build
  # → target/release/bundle/macos/Secretary.app (signed, hardened runtime)
  ```

  Tauri applies the hardened runtime automatically. **No entitlement and no
  Info.plist usage-description key is needed** for Touch ID on macOS (unlike
  Face ID on iOS) — the proof ran with none.

- **Unsigned / `pnpm tauri dev` builds may not present the sheet** — Apple
  documents unentitled/non-interactive processes failing `evaluatePolicy`
  (`LAErrorNotInteractive`-class). This is fail-safe by design: every
  unusable-biometry outcome classifies to `Unavailable` and the write re-auth
  falls back to the password dialog, so a dev build still works — it just
  never shows Touch ID. (Documented from Apple's docs; not re-proven
  empirically.)

- **Watch the presence outcomes live** by launching the bundle with stderr
  attached: `Secretary.app/Contents/MacOS/secretary-desktop` from a terminal,
  or `open -a <path/to/Secretary.app> --stderr <logfile>`.

- **Stale-copy gotcha:** Dock/Spotlight/`open -b` resolve the bundle
  *identifier* (`org.secretary.desktop`), which prefers an installed copy in
  `/Applications` over the one you just built. If a freshly built feature is
  mysteriously missing, check which binary is actually running
  (`ps -o command -p $(pgrep secretary-desktop)`).

- **Reproducing the re-auth prompts:** the gate is silent inside the grace
  window (seeded at every unlock, default 2 min) — set the Settings grace
  window to 0 minutes to make every write prompt.

## Test layers

```bash
pnpm test                               # Vitest — pure TS module unit tests
pnpm svelte-check                       # Type-check (Svelte + .ts); understands component module exports
pnpm lint                               # ESLint
# From repo root:
cargo test --release --workspace        # Rust backend unit + integration tests
# Locally only (not CI):
pnpm e2e                                # tauri-driver + WDIO end-to-end smoke
```

## Where to start

Start with the D.1.1 design spec, [`docs/superpowers/specs/2026-05-27-d11-tauri-walking-skeleton-design.md`](../docs/superpowers/specs/2026-05-27-d11-tauri-walking-skeleton-design.md) (layout, IPC contracts, session lifecycle, settings schema, error model, test plan), then the later slice specs in [`docs/superpowers/specs/`](../docs/superpowers/specs/) and the handoffs in [`docs/handoffs/`](../docs/handoffs/). Every write command goes through the re-auth gate (`src/lib/writeGuard.ts`); the vitest guard ([#280](https://github.com/hherb/secretary/issues/280)) fails if a newly registered Tauri command is not classified in `src/lib/writeCommands.ts`.
