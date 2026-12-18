# 1. Concepts

A few words come up everywhere in the apps. This chapter explains them once.

## Vault

A **vault** is a folder. Everything Secretary stores lives in that folder as
files. Every file that holds a secret is encrypted; the only unencrypted files
are `vault.toml` (the settings needed to start unlocking, no secrets) and the
public contact cards of the people you share with. Because a vault is just a folder, you choose where it lives: on your
computer, on a USB stick, or inside a folder that Dropbox, Google Drive,
iCloud Drive or OneDrive already syncs for you. Secretary has no server and no
account; nobody but you holds your vault.

What the company storing your cloud folder can see: how many files there are,
their sizes and when they change. What it cannot see: block names, record
names, the number of records, or any secret.

## Blocks and records

Inside a vault, secrets are grouped into **blocks**. A block is a named group
of records, for example "Work logins" or "Family bank accounts". The block is
also the unit of sharing: you share a whole block with someone, never a single
record.

A **record** is one entry, for example the login for one website. A record has:

- a **type**, which is free text you choose (for example `login`, `note`,
  `api-key`); there are no fixed templates;
- optional **tags**;
- one or more **fields**, each with a name (for example `username`,
  `password`, `url`) and a value. A value is either **text** or **bytes**
  (binary data, entered as base64 on the desktop app and as hex on iOS and
  Android).

Field values are hidden until you ask to reveal them.

## Your master password

You choose a **master password** when you create a vault. It is never stored
anywhere. Secretary turns it into a key with a deliberately slow calculation
(Argon2id, using 256 MiB of memory), so unlocking takes a moment and guessing
passwords is expensive for an attacker. Choose a long passphrase you can
remember.

**There is no password reset.** Nobody, including the authors of Secretary,
can open your vault without your password or your recovery phrase.

## Your recovery phrase

When you create a vault, Secretary shows you **24 words**. This recovery phrase
is a second, independent way to unlock the vault, and the only way back in if
you forget your password. Write it on paper and keep it somewhere safe and
private. Anyone who has these 24 words can open your vault, so treat the paper
like the key to a safe. Secretary shows the phrase only once.

## Devices and biometrics

Each phone or computer that opens a vault is a **device**. On iOS, Android and
the native macOS app you can let a device remember the vault, so you can unlock
with Face ID, Touch ID or your fingerprint instead of typing the password. This
stores a key in the device's secure hardware (the Secure Enclave on Apple
devices, the Keystore on Android) that is released only after a successful
biometric check. Each device and each vault is enrolled separately, and you can
"forget" a device at any time; the password and recovery phrase always keep
working.

## Trash

Deleting a **record** marks it as deleted; you can see deleted records with
**Show deleted** and restore them. Moving a **block** to Trash keeps the whole
block until you restore it or delete it forever. **Retention** is the number of
days after which trashed blocks may be permanently deleted (default 90 days);
purging happens only when you run it.

## Contacts

A **contact** is another Secretary user whose public **contact card** you have
imported, so that you can share blocks with them. Contact cards are exchanged
directly between people; Secretary never finds or imports them by itself.
