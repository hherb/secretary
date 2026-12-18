# 3. Everyday use

## Finding and revealing a secret

Pick a block, then a record, to see its fields. Values are hidden until you
ask for them:

- **Desktop:** the eye button reveals a value and the crossed-out eye hides it.
  A revealed value hides itself again after 20 seconds. Bytes values are shown
  as base64.
- **iOS, Android, macOS native:** **Reveal** / **Hide** next to each field. A
  revealed value hides itself after 30 seconds, and whenever you leave the app.

## Copying a secret

The desktop app and the native macOS app have a **Copy** button on a revealed
value. The clipboard is cleared 30 seconds later, and the copy is marked so
that clipboard managers and clipboard history do not keep it (on macOS and
Windows). On desktop, the clear empties the clipboard whatever it holds at that
moment, so copy anything else you need after the 30 seconds have passed; the
macOS app leaves the clipboard alone if you have copied something newer.

The iOS and Android apps cannot copy a value yet; reveal it and type it.

## Adding and editing records

- **Add:** "+ Add record" (desktop), "Add record" in the toolbar (iOS, shown
  when a block is selected), "Add" (Android).
- **Edit:** the **Edit** button on desktop; swipe a record and tap **Edit** on
  iOS; **Edit** on Android.

The editor has the same parts everywhere:

- **Type** — free text, for example `login`.
- **Tags** — add as many as you like.
- **Fields** — "+ Add field" / "Add field", then a name, a kind (text or
  bytes) and a value. Field names in a record must be different. On desktop
  bytes are entered as base64, on iOS and Android as hex.

Then **Save**. Values you type in the editor are not masked, so check who can
see your screen.

## Moving, deleting and restoring records

- **Move** a record to another block: "Move record" (desktop), swipe →
  **Move** (iOS), **Move** (Android), "Move…" (macOS). The option appears only
  when the vault has more than one block.
- **Delete** a record: it disappears from the list but is kept as deleted.
- **Restore** a deleted record: turn on **Show deleted**, then **Restore**.

## Blocks

- **New block** creates an empty block; give it a name.
- **Rename** changes only the name; the records are untouched. If another block
  already has that name, the apps warn you and offer "Save anyway".
- **Move a block to Trash** is available on the desktop app (the block card's
  trash action). The mobile apps and the native macOS app cannot trash a whole
  block yet; they can restore and purge blocks already in Trash.

## Trash and retention

Open **Trash** to see trashed blocks and when they were trashed. For each one:

- **Restore** puts it back.
- **Delete forever** removes it from this vault permanently. This cannot be
  undone.

**Empty trash** deletes every trashed block forever. **Run retention now**
first shows how many trashed blocks are older than your retention window, then
offers **Purge N items**. Retention never runs by itself; nothing is deleted
forever unless you do one of these.

Deleting forever removes the encrypted file from **your** vault only. If you
shared that block, the people you shared it with keep their own copies (see
[chapter 5](05-sharing.md)).

## Settings

Settings are stored inside the vault, so they follow the vault to every
device.

| Setting | Default | Range | Where |
|---|---|---|---|
| Auto-lock after inactivity | 10 minutes | 1 minute – 24 hours | desktop |
| Require password before edits | on | on / off | desktop |
| Use Touch ID on this Mac | on, when available | on / off (this device only) | desktop on macOS |
| Re-authentication grace window | 2 minutes | 0 – 60 minutes | all apps |
| Trash retention ("Delete trash after") | 90 days | 1 – 3650 days | all apps |

On iOS the gear button in the browse screen opens Settings; on Android it is
**Vault settings** (and, separately, **Device settings** for biometric
unlock); on the native macOS app Settings opens as a sheet.
