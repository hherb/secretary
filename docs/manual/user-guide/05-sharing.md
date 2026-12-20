# 5. Sharing with other people

Sharing is available in the **desktop app** only. You share a whole block,
never a single record, so put the records you want to share in a block of
their own first (for example "Shared with family").

> **Sharing is not finished end to end.** The desktop app can add a contact as
> a recipient of a block, which encrypts the block so that their keys can open
> it. None of the apps can yet bring a block someone shared with you into your
> own vault. Until that lands, sharing prepares the encrypted block but does
> not yet give the other person a way to read it in Secretary.

## Contact cards

To share with someone you need their **contact card**: a small file with their
public keys. It contains no secrets, so it can be sent by email or chat, but
you must be sure it really came from them; whoever gives you a card controls
what that contact can decrypt.

- **Export your own card:** **Contacts → Export my card → Export…**, choose a
  folder. Send the file to the person you want to share with.
- **Import someone else's card:** in the **Share** dialog, **Import a
  contact…**, then pick their card file.

Secretary never finds or imports cards by itself (for example from a shared
folder), because a card planted there by someone else would let them read
what you share. Get each card from the person directly, through a channel you
trust. The apps do not yet show a fingerprint you could compare with the person
over the phone, so the channel is your only check.

## Sharing a block

1. Hover over the block in the sidebar and choose **Share block**.
2. Pick the contact (import their card first if they are not listed).
3. Click **Share** and confirm with your password or Touch ID.

The block's record list shows **Shared with: …**, and in **Contacts** each
contact lists the blocks shared with them.

## Stopping sharing (revoking)

Choose **Stop sharing** next to the contact in the block's "Shared with" list,
or next to the block in that contact's entry in **Contacts**, then **Revoke**.
Secretary re-encrypts the block with a new key that the contact does not have.

What revoking **cannot** do: the contact keeps anything they already opened,
and any copy of the old encrypted block they already have. Revoking protects
future changes, not the past. The same is true of **Delete forever**: it
removes the block from your vault, not from anyone you shared it with.

## Deleting a contact

**Contacts → Delete** removes the card. If you still share blocks with that
contact, the app warns you that deleting the card does **not** revoke their
access, and the button reads **Delete anyway**. Revoke first if you want them
to lose access to future changes.
