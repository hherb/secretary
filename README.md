<p align="center">
  <img src="assets/secretary_logo.png" alt="Secretary" width="180">
</p>

# Secretary

A multi-platform secrets manager for passwords, API keys, secret notes, and similar credentials, designed for personal and family use without depending on any operated service.

---

## Why Secretary

Existing password managers fall into two camps: open-source-but-self-hosted (Bitwarden / Vaultwarden, KeePass), or polished-but-vendor-controlled (1Password, Dashlane, Apple Keychain). Most users need something simple to install, free of charge, with no ongoing service dependency, that supports family sharing including the inheritance case where children retain access to a deceased parent's credentials decades later.

That last requirement is the hard one. A vault that protects a credential for thirty or fifty years must defend against attacks that don't yet exist — most prominently, attacks by future quantum computers against the asymmetric primitives that protect data shared between users. Secretary therefore uses *post-quantum hybrid cryptography* from v1: every recipient-to-recipient key wrap and every signature combines a classical primitive with a NIST-standardized post-quantum primitive, so an attacker must break both to recover plaintext.

## Scope

Secretary is a client-only system. There is no server, no managed service, no hosted backend. Sync between devices uses any folder the user already has — iCloud Drive, Google Drive, Dropbox, OneDrive, a WebDAV mount on a home NAS, or a USB stick. Sharing between users uses any folder both parties can access.

**Platforms (as of 2026-12-18; built from source, nothing released yet):**
- Desktop: macOS, Linux, Windows — Tauri 2 (Rust backend + Svelte/TypeScript frontend), [desktop/](desktop/README.md)
- Mobile: iOS, Android — native apps (SwiftUI / Jetpack Compose) over the uniffi bindings ([ADR 0008](docs/adr/0008-native-mobile-via-uniffi.md)), [ios/](ios/README.md) and [android/](android/README.md)
- macOS native: a SwiftUI app with Touch ID ([ADR 0011](docs/adr/0011-macos-native-swiftui.md)), in preview; it takes over macOS from the Tauri app once it reaches parity
- Headless sync: the `secretary-sync` CLI ([cli/](cli/))
- Browser autofill: in development ([ADR 0010](docs/adr/0010-browser-autofill-native-messaging.md), [browser/](browser/README.md)); it fills nothing yet

**Using Secretary:** start with the [user guide](docs/manual/user-guide/index.md), which says what each app can and cannot do today.

**Target users:**
- Individuals managing their own credentials
- Families sharing credentials selectively, including across generations (inheritance)
- Small teams, eventually

**Not in scope:**
- Server-mediated sync, real-time push notifications, server-side enforcement of policies
- Anonymity / metadata privacy from the user's chosen cloud-folder host
- Defense against compromise of the OS, hardware, or trusted computing base
- Coercion resistance / plausible deniability (may be added in a future format version)

## Architecture

```
                    ┌──────────────────────────────────────┐
                    │         secretary-core (Rust)        │
                    │                                      │
                    │   • Cryptographic primitives         │
                    │   • Vault format read/write          │
                    │   • Identity, recipients, sharing    │
                    │   • Conflict resolution (CRDT)       │
                    │   • Memory hygiene (zeroize, secret) │
                    └──────────────┬───────────────────────┘
                                   │
                  ┌────────────────┼────────────────────┐
                  │                │                    │
            direct crate dep  PyO3 bindings    uniffi (Swift / Kotlin)
                  │                │                    │
                  ▼                ▼                    ▼
        ┌─────────────────┐  ┌──────────────┐  ┌─────────────────────┐
        │ Tauri 2 client  │  │ Python       │  │ Native iOS /        │
        │ (Rust backend + │  │ (scripts,    │  │ Android UI          │
        │ Svelte / TS UI) │  │ automation,  │  │ (SwiftUI / Compose) │
        │                 │  │ analysis)    │  │ + Shortcuts /       │
        │ macOS, Linux,   │  │              │  │ AutoFill            │
        │ Windows         │  │ Sub-project  │  │                     │
        │ Sub-project D   │  │ B            │  │ Sub-project B-uniffi│
        └─────────────────┘  └──────────────┘  └─────────────────────┘
```

The Rust core is the single source of truth for everything security-relevant — cryptography, vault parsing, key handling, conflict resolution. **Desktop** (macOS / Linux / Windows) is a single Tauri 2 codebase (Rust backend + Svelte/TypeScript frontend); secrets never leave Rust's deterministic-zeroize address space, and there is no localhost HTTP server (Tauri IPC is in-process via a custom URL scheme). **Mobile** (iOS / Android) is native — SwiftUI and Jetpack Compose apps consuming the core through the **uniffi** bindings, so they reach Keychain / Secure Enclave / Android Keystore / StrongBox + biometric-bound key release directly; uniffi is the mobile UI path. The Python (`secretary-ffi-py`) binding remains the automation / scripting path.

**Why this architecture:** see [docs/adr/0001-rust-core.md](docs/adr/0001-rust-core.md) for the original Rust-core decision, [docs/adr/0007-d-row-tauri.md](docs/adr/0007-d-row-tauri.md) for the 2026-05 pivot of the *desktop* UI from NiceGUI to Tauri 2, and [docs/adr/0008-native-mobile-via-uniffi.md](docs/adr/0008-native-mobile-via-uniffi.md) for the 2026-06 decision to keep *mobile* native (SwiftUI / Compose via uniffi) rather than Tauri-2-mobile — the hardware-backed-key-storage and biometric-bound-key-release story is what mobile needs and only the native frameworks provide off the shelf. The Rust-core layer mirrors the architecture used by Bitwarden, 1Password, Signal, and Mullvad — well-trodden territory.

## Cryptographic design at a glance

| Role | Primitive |
|---|---|
| Password KDF | Argon2id (m=256 MiB, t=3, p=1) |
| Symmetric AEAD | XChaCha20-Poly1305 (24-byte nonces, 256-bit keys) |
| KEM (recipient wraps) | X25519 ⊕ ML-KEM-768 hybrid |
| Signatures | Ed25519 ∧ ML-DSA-65 hybrid (both must verify) |
| Hash | BLAKE3 (general); SHA-256 (HKDF) |
| Recovery mnemonic | BIP-39, 24 words (256 bits) |

All hybrid constructions are designed so that an attacker must break *both* halves to compromise security. ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204) are the NIST-standardized post-quantum primitives at security level 3.

For the full cryptographic specification — sufficient detail to implement an interoperable client from scratch — see [docs/crypto-design.md](docs/crypto-design.md). For the on-disk byte format, see [docs/vault-format.md](docs/vault-format.md). For threats addressed and explicitly not addressed, see [docs/threat-model.md](docs/threat-model.md).

## Vault structure (summary)

A vault is a directory of files:

```
<vault-folder>/
  vault.toml                # cleartext metadata (no secrets)
  identity.bundle.enc       # dual-wrapped identity (master KEK + recovery KEK)
  manifest.cbor.enc         # encrypted, signed top-level index
  contacts/                 # imported public contact cards
  blocks/                   # one file per block (encryption + sharing unit)
  trash/                    # tombstoned blocks awaiting purge
```

A *block* is the unit of both encryption and sharing. A block contains 1 or more records (login, secure note, API key, SSH key, custom). Sharing a block means copying its file into a folder the recipient can access, with the recipient's per-recipient key-wrap added to the file's recipient table.

## Documentation

**Normative specifications** — the source of truth. A clean-room implementation in any language can be built from these alone, without reading the Rust source. This is verified during implementation by a Python conformance script that decrypts a published reference vault using only the spec.

| File | Purpose |
|---|---|
| [docs/glossary.md](docs/glossary.md) | Definitions of all terms used in the specs |
| [docs/threat-model.md](docs/threat-model.md) | Adversaries, attacks, defenses, explicit non-goals |
| [docs/crypto-design.md](docs/crypto-design.md) | Cryptographic constructions in spec-level detail |
| [docs/vault-format.md](docs/vault-format.md) | Byte-level on-disk format (v1) |
| [docs/adr/](docs/adr/) | Architecture decision records — eleven in total (0001–0011) |

**User and contributor manual** — informal companions to the specs.

| File | Purpose |
|---|---|
| [docs/manual/user-guide/](docs/manual/user-guide/index.md) | **End-user guide**: creating and unlocking a vault, everyday use, syncing between devices, sharing, recovery and troubleshooting, with a per-app feature table. |
| [docs/manual/primer/cryptography/](docs/manual/primer/cryptography/index.md) | A thirteen-chapter cryptography primer in plain language for curious users — what symmetric vs. asymmetric encryption is, why post-quantum hybrids matter, and how Secretary uses each idea. No prior background assumed. |
| [docs/manual/hardening-security.md](docs/manual/hardening-security.md) | User-facing guidance for pushing operational security beyond the (already strong) defaults. |
| [docs/manual/contributors/](docs/manual/contributors/index.md) | Contributor index: what each internal document is for and when to read it. |
| [docs/manual/contributors/differential-replay-protocol.md](docs/manual/contributors/differential-replay-protocol.md) | The cross-language differential-replay contract used by `core/tests/python/conformance.py --diff-replay` and the fuzz harness. |
| [docs/manual/contributors/side-channel-audit-internal.md](docs/manual/contributors/side-channel-audit-internal.md), [memory-hygiene-audit-internal.md](docs/manual/contributors/memory-hygiene-audit-internal.md), [ffi-secret-handling-internal.md](docs/manual/contributors/ffi-secret-handling-internal.md) | Internal audit memos (constant-time call sites, zeroize discipline, secrets across the FFI) — the handoff documents for the external review. |
| [CLAUDE.md](CLAUDE.md) | Contributor conventions, commands, CI guards and the architecture notes you cannot get from grepping. |
| [desktop/](desktop/README.md), [ios/](ios/README.md), [android/](android/README.md), [browser/](browser/README.md), [ffi/](ffi/secretary-ffi-bridge/README.md) | Per-component developer READMEs: status, layout, build and test commands. |

## Testing and hardening

### Fuzzing

A coverage-guided fuzz harness for the wire-format decoders lives in
[`core/fuzz/`](core/fuzz/README.md). It uses `cargo-fuzz` on a
path-scoped nightly toolchain and ships with a single-file NiceGUI
dashboard (`core/fuzz/monitor.py`) for running and watching
campaigns. Cross-language differential replay through the Python
conformance script (`conformance.py --diff-replay`) is documented in
[docs/manual/contributors/differential-replay-protocol.md](docs/manual/contributors/differential-replay-protocol.md).
See the [`core/fuzz/README.md`](core/fuzz/README.md) for how to run
it and how to promote findings into durable regression KATs.
Promoted regression inputs live under
[`core/tests/data/fuzz_regressions/`](core/tests/data/fuzz_regressions/)
and replay through
[`core/tests/fuzz_regressions.rs`](core/tests/fuzz_regressions.rs)
under the "must not panic" contract.

## License

AGPL 3.0. A commercial license is available for entities wanting to ship closed-source derivatives. See [LICENSE](LICENSE).

The user-facing application and the source code are *both* free of charge. Only commercial closed-source derivatives require a paid license.

## Project status

The Rust core and vault format are complete and frozen for v1; the FFI bindings, sync orchestration and working desktop, macOS, iOS and Android apps are built on top of it. **No release has been tagged** yet: the apps are built from source, there are no packaged or store builds, and v1.0 waits on the external cryptographic review. The [user guide](docs/manual/user-guide/index.md) describes what each app does today. Each row below is a one-line summary. [ROADMAP.md](ROADMAP.md) holds the per-slice detail and dates, and [docs/handoffs/](docs/handoffs/) the session-by-session history.

| Area | Status |
|---|---|
| **A — Rust core**: crypto design + on-disk format, primitives (NIST KAT-pinned), unlock, block + manifest formats, orchestrators, CRDT merge | ✅ Complete; format frozen for v1 |
| Clean-room conformance (`conformance.py`, `golden_vault_001/`) + cross-language differential replay | ✅ In CI, over the committed corpus |
| Coverage-guided fuzzing of the seven wire-format decoders | ✅ Harness in place; campaigns run locally, findings promoted to committed regressions |
| Hardening: side-channel review, memory-hygiene audit, threat-model and format-spec pass (Phase A.7) | ✅ Internal pass done |
| 2026-07-02 pre-release security audit ([#349](https://github.com/hherb/secretary/issues/349)–[#370](https://github.com/hherb/secretary/issues/370)) | ✅ All 22 findings closed, including crash recovery via `repair_vault` ([#350](https://github.com/hherb/secretary/issues/350)) |
| External cryptographic audit | 🚧 Pending |
| **B — FFI bindings**: one shared bridge projected onto PyO3 (Python) and uniffi (Swift / Kotlin) — unlock, create, open, block read / save / share / trash / restore / purge, record edit, block CRUD, sync | ✅ Complete through B.6 v2 |
| Per-device wrap slot for biometric unlock ([ADR 0009](docs/adr/0009-per-device-wrap-slot.md)) | ✅ Core + FFI |
| **C — Sync orchestration**: folder watching, conflict detection and resolution, merge through the open session, `secretary-sync` CLI daemon | 🚧 C.1, C.2 and C.4 (cross-device convergence) done; C.3 mobile adapters mostly shipped |
| **D — Desktop** (Tauri 2; macOS + Linux, Windows not a primary target) | 🚧 D.1 features shipped, D.2 packaging open: browse, edit, block CRUD, sharing + contacts + revoke, sync with conflict resolution, trash / purge / retention, password and Touch ID write re-auth |
| **D — Native macOS** (SwiftUI, [ADR 0011](docs/adr/0011-macos-native-swiftui.md)) | ✅ D.5.1–D.5.5; coexists with the Tauri macOS build until cutover |
| **D — iOS** (SwiftUI) | ✅ Password / recovery / Face ID unlock, browse, record + block CRUD, create / import, sync, trash, settings |
| **D — Android** (Jetpack Compose) | ✅ Same feature set, plus cloud-drive (SAF) vaults |
| **D — Browser autofill** ([ADR 0010](docs/adr/0010-browser-autofill-native-messaging.md)) | 🚧 Native-messaging host and per-fill open shipped; origin matching in progress |

A clean-room implementation in any language can be built from `docs/` alone. [core/tests/python/conformance.py](core/tests/python/conformance.py) proves it: a `uv run` script with no dependency on `secretary-core` that decrypts and verifies the `golden_vault_001/` reference vault, replays the cross-language merge and decoder KATs, and serves the fuzz harness's `--diff-replay` mode, all from the spec docs alone.

The project is intentionally being built slowly and carefully. Cryptographic systems that handle multi-decade-lifetime secrets are not the right place to optimize for time-to-MVP. See [ROADMAP.md](ROADMAP.md) for the phased plan.

## Contact

This is a personal project by [Horst Herb](https://github.com/hherb). Issues and pull requests on this repository are welcome once the foundation is in place — see the project status above.
