# 4. Syncing between devices

Secretary has no server. To use one vault on several devices, put the vault
folder inside a folder that a sync service you already use keeps up to date on
each device: Dropbox, Google Drive, iCloud Drive, OneDrive, a WebDAV or NAS
share, or even a USB stick you carry between computers. That service moves the
encrypted files; Secretary merges the changes.

## How it works

Each device writes its own changes into the vault folder. When two devices
change the vault while they cannot see each other's changes, the sync service
usually keeps both versions (often as "conflict copy" files). When Secretary
syncs, it reads every version it finds, checks each one's signature, and merges
them:

- Changes to **different** records or fields are simply combined.
- Two edits of the **same field** are merged automatically: the newer edit
  wins, and the app tells you how many fields it merged ("auto-merged — no
  action needed").
- A record that **another device deleted while you still have it** is the one
  case where Secretary asks you (see [Conflicts](#conflicts)).

Nothing is lost silently, with one rare exception described under
[Conflicts](#conflicts): a block one device created while another device was
offline, or a file the sync service has not finished downloading, is waited
for or kept rather than dropped.

## When each app syncs

| App | When it syncs |
|---|---|
| Desktop | Only when you click the sync pill in the top bar ("Sync now"). The pill shows "Never synced" or "Synced <time>". |
| iOS | Right after you unlock, and when you tap the sync badge. |
| Android | Right after you unlock (any method), and when you tap the badge ("Sync now"). |
| macOS native | Does not sync yet. If another device changed the vault, saving is refused and the app offers **Reload**. |
| `secretary-sync` | On demand (`once`) or continuously in the background (`run`). |

The iOS and Android apps watch the vault folder while it is open. When
something changes they show **Changes detected** on the badge, but they do not
sync until you tap it.

Syncing counts as a change, so it may ask you to confirm with Face ID,
fingerprint or your password (see
[chapter 2](02-create-and-unlock.md#confirming-before-changes)). The sync right
after unlock on iOS and Android does not ask.

### Android and cloud folders

On Android the app keeps a private working copy of the vault on the phone and
mirrors it to the cloud folder you picked with the system file picker. When you
open the vault, it first uploads any changes not yet uploaded, then downloads
the cloud copy, then opens and syncs. After each change it uploads again.
Google Drive and similar providers can be slow to show new files, so the app
retries and checks every upload; the first write to such a folder can take a
little longer.

## Conflicts

If a record you still have was deleted on another device, the app opens
**Resolve sync conflicts** (iOS: "Resolve conflicts"). For each such record
choose:

- **Keep mine** (the default) — keep the record; the deletion is ignored.
- **Accept delete** — let the deletion stand.

A record that was changed on some device *after* another device deleted it
stays, with all its fields, and the app does not ask. One rare exception: if a
third device changed the same record *before* the deletion and had not synced
yet, that older change is dropped without a message.

Then **Apply** (desktop: **Apply & finish sync**). **Cancel** closes the
dialog without applying your choices.

## "This vault looks older than expected"

Each device remembers the newest version of the vault it has seen. If the copy
in the folder is older than that, the app refuses to open it normally and
shows:

> **This vault looks older than expected.** This device last saw a newer
> version of this vault. That can happen after restoring a backup, but it can
> also mean your storage provider is serving an old copy.

This protects you against a storage provider, or someone with access to your
cloud folder, quietly putting back an old version of the vault (for example
one from before you changed a password or stopped sharing a block).

- If you **restored the vault from a backup on purpose**, or you are sure this
  copy is the current one, choose **Reset and open**. The device forgets what
  it had seen and opens this copy.
- Otherwise choose **Cancel**, wait for your sync service to finish, check the
  folder on your other devices, and try again.

**Reset and open** is offered after a **password** unlock. On iOS a recovery
phrase unlock shows this as an ordinary error, and on Android a recovery-phrase
or biometric unlock asks you to use your master password instead.

If an older copy turns up during a sync rather than at unlock, the sync applies
nothing ("Sync rejected" / "the vault in the folder is older than this device
has seen") and your vault is left as it was.

### "The sync record on this device is damaged"

The record of the newest version seen is a small file on the device itself, not
in the vault folder. If it cannot be read, or belongs to another vault, the app
cannot tell whether the folder holds an old copy, so it refuses to open the
vault and offers the same **Reset and open** choice. Your vault itself is not
affected. The same advice applies: reset if you are sure this copy is the
current one; otherwise cancel and check your other devices first. Once you have
unlocked with your master password and reset the record, biometric and recovery
phrase unlock work again.

If **Reset and open** fails as well ("Couldn't save this device's sync
record"), the app cannot write to the folder that holds the record. Check that
the device has free storage. On a computer, also check that the folder belongs
to you and that you can write to it, for example after `secretary-sync` was run
as another user:

- macOS: `~/Library/Application Support/secretary/sync`
- Linux: `~/.local/share/secretary/sync`

## Other sync messages

- **Some vault files are still syncing** — the sync service has not finished
  downloading a file. Wait a moment and sync again.
- **The vault changed on another device** — another device (or another app on
  this device) wrote the vault after you opened it, so your change was not
  saved, to avoid overwriting theirs. Sync (iOS offers **Sync now** right
  there; on the macOS app use **Reload**), then make your change again.
- **A sync is already running** — wait for it to finish.
- **The sync record on this device is damaged** / **couldn't be read** /
  **belongs to a different vault** — see
  [above](#the-sync-record-on-this-device-is-damaged). Lock the vault, unlock
  it with your master password, and choose **Reset and open**.

## The `secretary-sync` command-line tool

`secretary-sync` merges a vault folder without any app, for example on a
desktop computer that is always on, or a home server that holds the shared
folder. It needs the vault password, and it only syncs: it cannot read,
add or change secrets.

```bash
# one sync pass, prompting for the password on the terminal
secretary-sync once /path/to/vault

# keep running and sync whenever files change (Ctrl-C to stop)
secretary-sync run /path/to/vault

# unattended: password on standard input, no questions asked
printf '%s' "$PASSWORD" | secretary-sync run --password-stdin --non-interactive /path/to/vault
```

Useful options:

- `--password-stdin` reads the password from standard input instead of
  prompting.
- `--non-interactive` never asks questions; a record deleted elsewhere that you
  still have is **kept** ("Keep mine"). It requires `--password-stdin`.
- Interactively, the tool asks `Record <id> would be tombstoned by peer. Keep
  local? [y/n]`. An empty answer keeps the record; after 10 invalid answers it
  keeps the record too.
- `--state-dir <path>` sets where the tool keeps its own small state files. The
  default is `~/.local/share/secretary/sync` on Linux,
  `~/Library/Application Support/secretary/sync` on macOS and
  `%LOCALAPPDATA%\secretary\sync` on Windows. It must not be inside the vault
  folder.
- `run` only: `--debounce-ms` (default 500), `--poll-interval-secs` (default 0,
  off) and `--ready-window-ms` (default 2000, how long a file must stop growing
  before it counts as downloaded).
- `--log-format json` and `-v` / `-vv` for logging.

Only one `secretary-sync` can work on a vault on one computer at a time.

Exit codes: `0` success; `1` error; `2` usage error; `10` the vault looks older
than this tool last saw (see above); `12` files kept changing while it read
them; `13` a block file does not match the vault index; `14` another
`secretary-sync` is already running on this vault; `15` a block file has not
arrived yet, try again later.

If the tool reports that the vault looks older than expected and you are sure
the copy on disk is current, stop it, delete
`<state-dir>/<vault-id>.state.cbor`, and start it again.
