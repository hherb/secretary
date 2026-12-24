# Secretary Cryptographic Design

This document specifies all cryptographic constructions used by Secretary at sufficient detail for an interoperable clean-room reimplementation. It is normative: the Rust reference implementation in `core/` follows this document, not the other way around.

For the byte-level on-disk format, see [vault-format.md](vault-format.md). For the threats motivating each construction, see [threat-model.md](threat-model.md). Terminology follows [glossary.md](glossary.md).

---

## 1. Suite v1: `secretary-v1-pq-hybrid` (suite-id `0x0001`)

All v1 vaults use this suite. Future suites will be assigned increasing IDs and may coexist within the same vault on a per-block basis.

### 1.1 Primitive choices

| Role | Algorithm | Specification | Reference Rust crate |
|---|---|---|---|
| Password KDF | Argon2id | RFC 9106 | `argon2` (RustCrypto) |
| Symmetric AEAD | XChaCha20-Poly1305 | RFC 8439 + XChaCha20 extension | `chacha20poly1305` (RustCrypto) |
| Classical KEM | X25519 | RFC 7748 | `x25519-dalek` |
| Post-quantum KEM | ML-KEM-768 | NIST FIPS 203 | `ml-kem` (RustCrypto) |
| Classical signature | Ed25519 | RFC 8032 | `ed25519-dalek` |
| Post-quantum signature | ML-DSA-65 | NIST FIPS 204 | `ml-dsa` (RustCrypto) |
| Hash (general / fingerprints) | BLAKE3-256 | BLAKE3 spec | `blake3` |
| Hash (HKDF instantiation) | SHA-256 | FIPS 180-4 | `sha2` (RustCrypto) |
| HKDF | HKDF-SHA-256 | RFC 5869 | `hkdf` (RustCrypto) |
| Recovery mnemonic encoding | BIP-39 (English wordlist) | BIP-39 | `bip39` |
| CSPRNG | OS-backed via `getrandom` | per-platform | `getrandom`, `rand_core::OsRng` |
| Memory hygiene | `zeroize` traits | n/a | `zeroize`, `secrecy`, `subtle` |

A clean-room implementation may substitute equivalent libraries provided the on-the-wire bytes are bit-identical and all test vectors pass.

### 1.2 Argon2id parameters (default)

```
algorithm  = Argon2id
version    = 0x13 (Argon2 v1.3)
memory     = 262144 KiB (256 MiB)
iterations = 3
parallelism = 1
salt       = 32 random bytes (per vault, stored cleartext in vault.toml)
output     = 32 bytes (master_kek)
```

Parameters are recorded in `vault.toml` so a vault is portable across devices regardless of the creating device's tuning. Memory may be reduced to 64 MiB on memory-constrained devices (mobile creating a new vault on an older phone), but never below 64 MiB. Iterations may be raised; never lowered.

### 1.3 Domain-separation tags

All KDF inputs, signature inputs, and AEAD AAD values are prefixed with a fixed ASCII tag identifying the construction. Domain separation prevents cross-protocol attacks where bytes valid in one role could be replayed in another.

| Tag | Role | Used in |
|---|---|---|
| `secretary-v1-recovery-kek` | HKDF info | Deriving Recovery KEK from BIP-39 entropy (§4) |
| `secretary-v1-id-wrap-pw` | AEAD AAD prefix | Wrapping Identity Block Key under Master KEK (§5) |
| `secretary-v1-id-wrap-rec` | AEAD AAD prefix | Wrapping Identity Block Key under Recovery KEK (§5) |
| `secretary-v1-id-bundle` | AEAD AAD prefix | Identity Bundle encryption (§5) |
| `secretary-v1-device-kek` | HKDF info | Deriving Device KEK from device secret (§5a) |
| `secretary-v1-id-wrap-dev` | AEAD AAD prefix | Wrapping Identity Block Key under Device KEK (§5a) |
| `secretary-v1-hybrid-kem` | HKDF salt | Combining classical and PQ shared secrets (§7) |
| `secretary-v1-hybrid-kem-transcript` | BLAKE3 prefix | Hybrid-KEM transcript hash (§7) |
| `secretary-v1-block-content-key-wrap` | HKDF info | Producing wrap key from hybrid-KEM combiner output (§7) |
| `secretary-v1-block-key-wrap` | AEAD AAD prefix | Wrapping per-recipient block content key (§7) |
| `secretary-v1-block-sig` | Signature message prefix | Hybrid signature on a block file (§8) |
| `secretary-v1-manifest-sig` | Signature message prefix | Hybrid signature on a manifest file (§8) |
| `secretary-v1-card-sig` | Signature message prefix | Self-signature on a Contact Card (§6) |
| `secretary-v1-fingerprint` | BLAKE3 keyed-hash key (via SHA-256 reduction) | Computing a Contact Card fingerprint (§6.1) |

All tags are encoded as ASCII bytes without trailing NUL or length prefix; they are concatenated directly with the bytes they domain-separate.

**Tag-disambiguation invariant.** No tag in this table may be a prefix of any other tag *when the tagged inputs could collide as bytes for the same primitive*. v1 has one prefix relation — `secretary-v1-hybrid-kem` is a strict prefix of `secretary-v1-hybrid-kem-transcript` — but the two are unambiguous because they feed different primitives in different positions: the former is consumed as the HMAC-SHA-256 salt input to HKDF-Extract (where it is keyed into HMAC's setup, never read as raw bytes), the latter is the initial 34 bytes of a BLAKE3 input followed by fixed-length fingerprints and ciphertexts. Any future tag added to this table that participates in a same-primitive same-position role with an existing tag MUST first break the prefix relation.

---

## 2. Key hierarchy

```
Master Password ──Argon2id(salt, params)──▶ Master KEK ────┐
                                                             ├─▶ wraps Identity Block Key
Recovery Mnemonic (BIP-39, 24w) ──HKDF─────▶ Recovery KEK ──┘

Identity Block Key ─AEAD─▶ Identity Bundle (containing all four secret keys)
                  │
                  └─AEAD─▶ Manifest

Per Block:
  Block Content Key (random 256-bit) ─AEAD─▶ Block plaintext (records)
  Block Content Key ─Hybrid KEM wrap─▶ recipient_1
                                     ─▶ recipient_2
                                     ─▶ ...
                                     ─▶ owner (always present as a recipient)
```

Each level isolates a different concern:

- **Master Password / Recovery Mnemonic** are user-held credentials, never persisted by Secretary.
- **Master KEK / Recovery KEK** are deterministic derivations from the credentials. Computed on demand, zeroized after use.
- **Identity Block Key** is a random 256-bit symmetric key that does not leave the owner's installation. Its job is to encrypt the Identity Bundle and the Manifest. It exists separately from the Master KEK so that changing the password does not require re-encrypting the manifest and bundle — only re-wrapping the Identity Block Key.
- **Block Content Keys** are random 256-bit symmetric keys, one per block (rotated on policy events such as recipient removal).

Rotation policy:
- Master password change: re-derive Master KEK, re-wrap Identity Block Key under new Master KEK. Identity Bundle and Manifest unchanged.
- Recovery mnemonic rotation: generate new mnemonic, re-derive Recovery KEK, re-wrap Identity Block Key under new Recovery KEK. Old mnemonic invalidated.
- Identity Block Key rotation: generate new key, re-encrypt Identity Bundle and Manifest, re-wrap under both Master KEK and Recovery KEK. Recommended on suspected device compromise.
- Block Content Key rotation: generate new key, re-encrypt block, re-wrap for all current recipients. Always done after removing a recipient (note: prior leaked key still decrypts prior cloud copies — see threat-model §4 limitation 2).

---

## 3. Master KEK derivation

Given `password : bytes`, `salt : 32 bytes`, `argon_params : (memory_kib, iterations, parallelism)`:

```
master_kek = Argon2id(
    password = password,
    salt     = salt,
    memory   = memory_kib,
    time     = iterations,
    parallel = parallelism,
    output_len = 32,
    type     = Argon2id,
    version  = 0x13,
)
```

The `master_kek` is a 32-byte symmetric key used directly as the AEAD key for the `wrap_pw` field of the Identity Bundle (see §5).

The `salt` is generated with the OS CSPRNG at vault creation and stored cleartext in `vault.toml`. The salt is *not* secret; its purpose is to prevent precomputation across different vaults using the same password.

---

## 4. Recovery KEK derivation

The recovery mnemonic is generated as 256 bits of OS-CSPRNG entropy at vault creation, then encoded as a 24-word BIP-39 phrase from the standard English wordlist for transcription. (BIP-39's 24-word phrases encode 256 bits + 8 checksum bits = 24 × 11 = 264 bits.)

To derive the Recovery KEK from a user-entered mnemonic:

```
1. Validate the BIP-39 word list and checksum. Reject on failure.
2. entropy = the 256-bit payload extracted from the validated mnemonic
3. recovery_kek = HKDF-SHA-256(
       ikm  = entropy,
       salt = 32 bytes of zero,
       info = "secretary-v1-recovery-kek",
       len  = 32,
   )
```

We deliberately do *not* run Argon2id on the recovery mnemonic. The mnemonic carries 256 bits of entropy from a CSPRNG; password stretching is unnecessary and would only slow legitimate use. (Argon2id is appropriate for low-entropy human-chosen passwords, not for high-entropy random secrets.)

The mnemonic itself is never persisted; the application discards both it and the derived `recovery_kek` from memory (zeroized) after wrapping or unwrapping the Identity Block Key.

---

## 5. Identity Bundle wrap

The Identity Bundle is the AEAD-encrypted CBOR-serialized record:

```cbor
{
  "user_uuid":       <bstr 16>,
  "display_name":    <tstr>,
  "x25519_sk":       <bstr 32>,
  "x25519_pk":       <bstr 32>,
  "ml_kem_768_sk":   <bstr 2400>,
  "ml_kem_768_pk":   <bstr 1184>,
  "ed25519_sk":      <bstr 32>,
  "ed25519_pk":      <bstr 32>,
  "ml_dsa_65_sk":    <bstr 32>,    ; FIPS 204 seed (xi); see note below
  "ml_dsa_65_pk":    <bstr 1952>,
  "created_at":      <u64 unix-millis>,
}
```

**Note on `ml_dsa_65_sk`:** The on-disk encoding is the 32-byte FIPS 204 KeyGen seed (`xi`), not the 4032-byte expanded signing-key form. The expanded form is a deterministic function of the seed (`MlDsa65::from_seed(xi)` recomputes it identically every time), so the seed is information-equivalent and 4 KiB smaller per identity bundle. We chose the seed because the upstream `ml-dsa` crate marks the 4032-byte expanded encoding `#[deprecated]` and our build runs `cargo clippy --all-targets -- -D warnings`. See `core/src/crypto/sig.rs` module docs for the full rationale, and §14 for the size-summary entry.

Encryption proceeds as follows:

```
1. Generate identity_block_key = 32 bytes from OS CSPRNG.
2. nonce_id = 24 random bytes from OS CSPRNG.
3. plaintext = canonical CBOR encoding of the bundle above.
4. aad_id    = "secretary-v1-id-bundle" || vault_uuid (16 bytes)
5. (ct_id, tag_id) = XChaCha20-Poly1305-Encrypt(
       key  = identity_block_key,
       nonce = nonce_id,
       aad  = aad_id,
       plaintext = plaintext)
```

Then the Identity Block Key is wrapped twice:

```
6. nonce_pw = 24 random bytes.
   (ct_pw, tag_pw) = XChaCha20-Poly1305-Encrypt(
       key  = master_kek,
       nonce = nonce_pw,
       aad  = "secretary-v1-id-wrap-pw" || vault_uuid,
       plaintext = identity_block_key)

7. nonce_rec = 24 random bytes.
   (ct_rec, tag_rec) = XChaCha20-Poly1305-Encrypt(
       key  = recovery_kek,
       nonce = nonce_rec,
       aad  = "secretary-v1-id-wrap-rec" || vault_uuid,
       plaintext = identity_block_key)
```

The `identity.bundle.enc` file structure is given in [vault-format.md](vault-format.md) §3.

Decryption is the obvious reverse: try `master_kek` first; on AEAD failure, try `recovery_kek`. AEAD failure with the correct password means file corruption, not wrong password — a wrong password produces tag failure, which is indistinguishable from corruption to the cryptography but distinguishable to the user (the UI prompts to re-enter the password before reporting corruption).

---

## 5a. Device-slot wrap (per-device credential)

A vault MAY carry zero or more *device slots*, each an independent way to recover the
Identity Block Key (IBK) defined in §5. A device slot is created when a device enrolls for
hardware-backed/biometric unlock (ADR 0009).

Given a fresh `device_secret` (32 bytes from the OS CSPRNG, generated at enrollment and
never persisted inside the vault):

```
device_kek = HKDF-SHA-256(
    ikm  = device_secret,
    salt = 32 bytes of 0x00,
    info = "secretary-v1-device-kek",
    len  = 32,
)
(ct_dev, tag_dev) = XChaCha20-Poly1305-Encrypt(
    key       = device_kek,
    nonce     = 24 bytes from the OS CSPRNG,
    aad       = "secretary-v1-id-wrap-dev" || vault_uuid,
    plaintext = identity_block_key,        # the SAME 32-byte IBK as wrap_pw / wrap_rec (§5)
)
```

As with the recovery KEK (§4), Argon2id is deliberately NOT used: the device secret carries
256 bits of CSPRNG entropy, so stretching is unnecessary. The `device_secret` and
`device_kek` are zeroized after wrapping/unwrapping.

Decryption: derive `device_kek` from the supplied `device_secret`, then AEAD-decrypt
`(ct_dev, tag_dev)` to recover the IBK. AEAD tag failure means a wrong device secret (or
corruption — indistinguishable to the cryptography; see §5 and vault-format §3), surfaced to the UI as
wrong-secret. The on-disk container is [vault-format.md](vault-format.md) §3a.

**Revocation boundary.** All device slots wrap the *same* IBK, and v1 has no IBK
rotation. Deleting `devices/<uuid>.wrap` therefore removes only that one wrap copy — it is
effective against a device that no longer holds its wrap bytes, but **not** against a
compromised device that retained its own `devices/<uuid>.wrap` + `device_secret` (that
pair decrypts the IBK indefinitely) or against a cloud provider's version history. This is
the deliberate opposite of the block-content-key path (§7.3), which rotates `K` on every
share/revoke and so is forward-secret. Because the IBK decrypts the entire identity bundle,
a genuinely compromised device implies whole-vault-identity compromise; recovery is a new
vault, not a slot deletion. (Note also that the §3a wrap header binds only `vault_uuid` in
its AAD, not `device_uuid`; the `device_uuid` structural check is what prevents cross-slot
confusion, and it does not weaken the tag.) See ADR 0009 for the rationale.

---

## 6. Contact Cards and fingerprints

A Contact Card is a public, signed artifact representing a user's identity to others. Cleartext (not encrypted; the public keys are the point of the card):

```cbor
{
  "card_version":  1,
  "contact_uuid":  <bstr 16>,           ; same as user_uuid in the bundle
  "display_name":  <tstr>,
  "x25519_pk":     <bstr 32>,
  "ml_kem_768_pk": <bstr 1184>,
  "ed25519_pk":    <bstr 32>,
  "ml_dsa_65_pk":  <bstr 1952>,
  "created_at":    <u64 unix-millis>,
  "self_sig_ed":   <bstr 64>,            ; over the canonical CBOR of all fields above (without sig fields)
  "self_sig_pq":   <bstr 3309>,           ; ML-DSA-65 signature, same message as above
}
```

The signed message for both `self_sig_ed` and `self_sig_pq` is:

```
"secretary-v1-card-sig" || canonical_cbor(card_without_sig_fields)
```

A card whose signatures don't both verify is rejected on import.

**`display_name` is at most 4096 bytes of UTF-8.** Writers MUST NOT emit a
longer one and readers MUST reject one. This is a v1 profile bound, not a
canonical-form rule: it bounds what a reader RETAINS from attacker-supplied
variable-length text taken from the attacker-writable vault folder. It does
not bound peak memory during parse — a general-purpose CBOR parse allocates
the string before this cap is ever consulted — only how long the decoded
value is allowed to live afterward, including across the signature check
that follows. The reference implementation has enforced exactly this limit
since PR #11 (`20ebc053`), on parse and on both encode paths, so stating it
narrows nothing the REFERENCE reader accepts and forbids nothing a v1 writer
emits. It does bind a clean-room reader that had no such bound: this repo's
own `conformance_lib/wire/card.py` accepted a longer `display_name` until the
slice that wrote this paragraph, and had to gain the check in the same
commit. That is the intended effect of stating the rule — a §6 MUST binds
every conformant card reader — but it is a narrowing for readers built from
`docs/` alone, and is recorded as one rather than claimed away.

### 6.1 Card fingerprint

Fingerprints support OOB verification. The fingerprint is computed as:

```
fingerprint_bytes = BLAKE3-keyed-hash(
    key = SHA-256("secretary-v1-fingerprint")[..32],
    input = canonical_cbor(complete_card_including_sigs),
    out_len = 16,            ; 128 bits is sufficient for human verification
)
```

For UI presentation:

- **Mnemonic form**: 12 words from the BIP-39 English wordlist, derived from `fingerprint_bytes` by reading 11 bits at a time (12 × 11 = 132 bits; the trailing 4 bits are ignored). Used for verbal verification ("read me your fingerprint").
- **Hex form**: lowercase hex of `fingerprint_bytes`, grouped in 4-character blocks separated by spaces (`abcd 1234 ...`). Used for visual verification (showing on screen, comparing pasted text).

A clean-room implementation must produce identical mnemonic and hex strings for any given card.

### 6.2 Canonical CBOR encoding

Every byte string referenced as `canonical_cbor(...)` in this document — the §6 self-signed message, the §6.1 fingerprint input, the §5 Identity Bundle plaintext, the §9 block-record body, the §10 manifest, and `sender_pk_bundle` / `recipient_pk_bundle` in §7 — is produced by the **deterministic encoding profile of RFC 8949 §4.2.1**:

1. **Map keys are sorted bytewise lexicographically by their canonical encoded form.** For maps with text-string keys (the common case in this spec), this reduces to: shorter keys first; among keys of equal length, bytewise UTF-8 compare. The field listings in this document are descriptive of *which* fields exist; they are **not** normative for byte order.
2. **Definite-length encoding** for all maps, arrays, and byte/text strings.
3. **Shortest-form integer and length prefixes.** Integers and length headers use the smallest CBOR major-type-0 / major-type-1 / length encoding that fits. Negative integers are encoded as major type 1 with the same shortest-form rule.
4. **No tags, no floats, no indefinite-length items** anywhere in v1 records.
5. **Duplicate map keys are forbidden** (RFC 8949 §5.4); decoders MUST reject input that contains them. This reject-MUST is scoped to the material a decoder *interprets* — every map whose keys it dispatches on. It does **not** reach inside a forward-compat unknown subtree (vault-format §6.3.2), whose contents the decoder cannot interpret and must reproduce byte-for-byte on re-encode; a decoder therefore accepts a repeated key, and a key order of its own, *within* such a subtree. Rule 1 is scoped the same way and for the same reason. This is a limit on what a decoder may reject, not a licence for an encoder: the version that authors an extension is bound by all six rules inside its own subtrees, and a decoder that understands the extension interprets it and applies them. vault-format §4.2 states the per-rule split and the preservation requirement in full.

Every such byte string is also bound by one limit that is not part of RFC 8949 §4.2.1's profile:

6. **Nesting depth is at most 256.** No chain of arrays, maps and tags, each held directly inside the one before it, may be longer than 256. The chain starts at the outermost item of the byte string being decoded, when that item is itself an array, map or tag. A scalar is not a level: an integer inside 256 nested arrays is within the limit, and a 257th array around it is not. Unlike rules 1 and 5, this limit is **not** scoped to interpreted material: it binds inside a forward-compat unknown subtree exactly as elsewhere, because a reader must walk a subtree's structure before it can retain it. Writers MUST NOT emit a longer chain, and readers MUST reject one. A tag is counted although rule 4 forbids tags, so that a body breaking both rules is reported the same way by every reader (vault-format §4.2's well-formedness precondition). This is a v1 profile bound, not a canonical-form rule. The reference implementation's readers have enforced exactly this limit since v1, as to which bodies they accept, so stating it narrows nothing a v1 reader accepts, and it bounds the stack a parser needs on input taken from the attacker-writable vault folder (§6 contact cards). Depth is counted from the root of the byte string being decoded, so a record inside a block plaintext is measured from the block's root.

A clean-room implementation passing the equivalent of `cbor2.dumps(record, canonical=True)` (Python) or sorting and shortest-form-encoding manually produces bit-identical bytes to this reference. That idiom is for **authoring your own bytes**; it is not a way to re-emit a forward-compat unknown subtree received from another version, because `canonical=True` re-sorts nested map keys and so destroys the entry order a reader is obliged to reproduce — an obligation that comes from vault-format §4.2's byte-preservation requirement and §4.3 step 4, not from rule 1's scoping, which merely permits such a subtree to arrive unsorted. The KAT files under `core/tests/data/` pin the byte form for v1 cards.

---

## 7. Hybrid KEM (per-recipient block-key wrap)

To wrap a *Block Content Key* `K` (32 bytes) for a recipient whose public keys are `pk_x` (X25519) and `pk_pq` (ML-KEM-768):

```
1. (ct_x,  ss_x ) = X25519-Encap(pk_x)         ; ct_x is 32 bytes (sender's ephemeral X25519 pk),
                                                ; ss_x is the 32-byte X25519 shared secret
2. (ct_pq, ss_pq) = ML-KEM-768-Encaps(pk_pq)   ; ct_pq is 1088 bytes, ss_pq is 32 bytes
3. transcript = BLAKE3(
       "secretary-v1-hybrid-kem-transcript"
       || sender_card_fingerprint (16 bytes)
       || recipient_card_fingerprint (16 bytes)
       || ct_x   (32 bytes)
       || ct_pq  (1088 bytes)
   )    ; 32 bytes
4. prk = HKDF-SHA-256-Extract(
       salt = "secretary-v1-hybrid-kem",
       ikm  = ss_x || ss_pq || ct_x || ct_pq || sender_pk_bundle || recipient_pk_bundle)
5. wrap_key = HKDF-SHA-256-Expand(
       prk  = prk,
       info = "secretary-v1-block-content-key-wrap" || transcript,
       len  = 32)
6. nonce_w  = 24 random bytes (OS CSPRNG)
7. (ct_w, tag_w) = XChaCha20-Poly1305-Encrypt(
       key   = wrap_key,
       nonce = nonce_w,
       aad   = "secretary-v1-block-key-wrap" || block_uuid (16 bytes) || transcript,
       plaintext = K)
```

`sender_pk_bundle` and `recipient_pk_bundle` are the canonical CBOR encodings of `(x25519_pk, ml_kem_768_pk, ed25519_pk, ml_dsa_65_pk)` in that order — these are the same bytes as appear in the Contact Card before signatures.

The **wire form** of the per-recipient wrap (the contents of one entry in the block file's recipients table) is:

```
recipient_fingerprint  (16 bytes)
ct_x                   (32 bytes)
ct_pq                  (1088 bytes)
nonce_w                (24 bytes)
ct_w + tag_w           (32 + 16 = 48 bytes)   ; AEAD ciphertext of K plus its tag
```

Total: 16 + 32 + 1088 + 24 + 48 = **1208 bytes per recipient**.

### 7.1 Decap (recipient side)

Given the recipient's secret keys `sk_x`, `sk_pq` and the wire form above:

```
1. ss_x  = X25519-Decap(sk_x, ct_x)
2. ss_pq = ML-KEM-768-Decaps(sk_pq, ct_pq)
3. Recompute transcript and wrap_key as in §7 steps 3–5 (sender_pk_bundle and recipient_pk_bundle are obtained from the sender's card and the recipient's own bundle).
4. K = XChaCha20-Poly1305-Decrypt(
       key   = wrap_key,
       nonce = nonce_w,
       aad   = "secretary-v1-block-key-wrap" || block_uuid || transcript,
       ciphertext = ct_w,
       tag   = tag_w)
```

If either KEM decap fails or the AEAD tag fails, the wrap is rejected.

### 7.2 Why include both ciphertexts and both public keys in the HKDF input?

Including both KEM ciphertexts in the HKDF input binds the wrap key to the exact transcript: an adversary who attempts to substitute one half of the hybrid (e.g., replace `ct_pq` with their own) will produce a different transcript, hence a different wrap key, hence AEAD tag failure. This defends against a class of "KEM-sneak" attacks where a flawed combiner allows an attacker to bypass the post-quantum half by malleating the classical half (or vice versa).

### 7.3 Re-keying on share and revoke

Both the share and revoke operations generate a fresh `block_content_key` (`K`) and re-wrap it via §7 for the full *post-operation* recipient set (the prior set plus one on share, minus one on revoke). Every share and every revoke therefore rotates the content key: an attacker who recorded a prior on-disk block version still holds the §7 wraps to the *prior* `K`, so revocation is forward-only — it protects only block-versions written after it (see [vault-format.md](vault-format.md) §6.5.1). The block owner is always among the recipients (§9) and cannot be revoked, so the re-wrap set is never empty. The hybrid wrap construction itself — X25519-Encap + ML-KEM-768-Encaps, mixed through the BLAKE3 transcript and HKDF-SHA-256 into an XChaCha20-Poly1305 wrap — is unchanged by either operation.

---

## 8. Hybrid signatures

To sign a message `m` with the user's identity:

```
1. message = "secretary-v1-{role}-sig" || canonical_bytes(m)
   where {role} is one of: "block", "manifest", "card"
2. sig_ed  = Ed25519-Sign(sk_ed, message)        ; 64 bytes
3. sig_pq  = ML-DSA-65-Sign(sk_pq, message)      ; 3309 bytes (FIPS 204 ML-DSA-65 fixed signature size)
4. The hybrid signature is the pair (sig_ed, sig_pq). Each is carried in its own length-prefixed field on disk; the length prefix exists for forward compatibility with future suites that may use larger PQ signature sizes.
```

To verify:

```
1. Reconstruct message exactly as above.
2. Verify both Ed25519-Verify(pk_ed, message, sig_ed) AND ML-DSA-65-Verify(pk_pq, message, sig_pq).
3. Both must return success. If either fails, the signature is invalid.
```

**Ed25519 verification criteria.** Step 2's Ed25519 half is the *cofactorless* check, with no
extra strictness (not `verify_strict`). With `A` the 32-byte public key, and `R` and `S` the
first and last 32 bytes of the signature:

1. Reject unless `S`, read as a little-endian integer, is less than the group order `L`.
2. Decode `A` to a curve point, and reject if there is none. The decoding is permissive: a
   y-coordinate of `p` or more is reduced mod `p`, and a set sign bit is accepted when `x = 0`.
   Small-order and mixed-order points are not rejected.
3. Compute `k = SHA-512(R || A || message) mod L`, over the bytes of `R` and `A` as received.
4. Accept if and only if the canonical encoding of `[S]B - [k]A` equals the bytes of `R`.

`R` is compared as bytes and never decoded, so a non-canonical `R` is always rejected. The
cofactored equation `[8][S]B = [8]R + [8][k]A` is NOT equivalent: it accepts some signatures
with a mixed-order `A` or `R` that step 4 rejects.

This is a pinned choice so that a clean-room implementation accepts exactly the same signature
set. It is safe here because the Ed25519 half is AND-ed with ML-DSA-65 (malleating one half
cannot produce a second valid *hybrid* signature that also passes ML-DSA), signatures live
inside the signed envelope and are never used as identifiers or map keys (fingerprints and
UUIDs are), and no protocol decision depends on signature-bit uniqueness. Any change to this
set, whether stricter or looser, is a suite-version change, not a silent one.

*Correction (2026-12-24, #895):* this section previously specified the cofactored equation and
said non-canonical encodings of `R` were accepted. No v1 implementation did either. The text
now states what v1 has always checked; no implementation and no byte on disk changes.

ML-DSA-65 signatures are variable-length (the ML-DSA spec allows rejection sampling, producing different signature lengths per attempt). The disk format records the actual length in a `sig_len_pq` field.

---

## 9. Block Content Key generation and AEAD

A block's plaintext is its CBOR-encoded record list (see [vault-format.md](vault-format.md) §4.2). Encryption:

```
1. block_content_key = 32 bytes from OS CSPRNG.
2. nonce_b = 24 random bytes from OS CSPRNG.
3. plaintext = canonical CBOR of the block body.
4. aad_b = serialized block header bytes — see vault-format.md §4.1
5. (ct_b, tag_b) = XChaCha20-Poly1305-Encrypt(
       key   = block_content_key,
       nonce = nonce_b,
       aad   = aad_b,
       plaintext = plaintext)
```

Then `block_content_key` is wrapped per-recipient via §7. The owner is always a recipient (otherwise the block would be unreadable to its creator).

After encryption, the entire block file (header + recipient table + nonce + ciphertext + tag) is signed via §8 with role `"block"`. The signing is over all bytes preceding the signature fields themselves.

Nonce reuse must never happen: a fresh `nonce_b` is generated on every block edit (every time a block is rewritten to disk). The combination `(block_content_key, nonce_b)` must be unique. Since the content key is rotated only on policy events and 24-byte nonces have a birthday bound at 2^96, nonce collision is statistically negligible.

---

## 10. Manifest signing and rollback resistance

The Manifest's plaintext (vault-format.md §4.2) is AEAD-encrypted under the *Identity Block Key*. The AAD is the manifest file header bytes (42 bytes from `magic` through `last_mod_ms` inclusive — see vault-format.md §4.1). Binding the header to the AEAD ensures that header fields including `file_kind = 0x0002` (which distinguishes manifest from other Secretary file types) and `vault_uuid` cannot be modified without invalidating the AEAD tag.

The entire encrypted manifest file is then hybrid-signed with role `"manifest"` over its complete bytes preceding the signature fields. The signature provides cross-vault and cross-author authenticity even if the AAD construction is somehow circumvented.

Rollback resistance is achieved at two levels:

1. **Per-block** — the manifest's `blocks` array carries a BLAKE3 fingerprint of each block file's complete bytes. Substituting an older block file invalidates the manifest signature.

2. **Per-manifest** — the manifest carries a vault-level vector clock. Each device maintains an OS-local "highest vector clock seen for this vault". On loading a manifest:
   - If the new clock is greater-than-or-equal-to (component-wise) the highest seen → accept and update highest seen.
   - If the new clock is *strictly dominated by* the highest seen → reject as rollback. UI offers explicit "I am restoring from a backup; accept anyway" override.
   - If the new clock is *concurrent* (some components higher, some lower) → trigger merge. The merged manifest's vector clock is the component-wise max of the two, plus one for the merging device.

The "highest seen" state is stored per-vault in the OS keystore (so it shares the device's tamper resistance) and persists across application restarts. Destroying it (e.g., re-installing Secretary on the same device) returns the device to a "no history" state — the next manifest is accepted regardless of its clock, and rollback resistance is reset on that device.

A read-only load MAY evaluate this check after decoding the manifest — nothing has been written, and a skipped or late check self-heals on the next load against the persisted baseline. Any operation that **rewrites the manifest as part of loading it** (e.g. crash repair, vault-format.md §9) MUST evaluate the check on the committed (pre-tick) clock *before* its first write, keyed by the verified manifest `vault_uuid`, and MUST fail closed if an existing "highest seen" baseline cannot be read: after the operation's own clock tick, a strictly-dominated clock becomes concurrent and the rollback is laundered permanently. A genuinely absent baseline (never-synced device, deliberate reset) skips the check as above; if the implementation cannot determine whether a baseline exists (e.g. the baseline store itself is inaccessible), it MUST also fail closed — absence must be proven, not assumed. A read-only *preview* of such a rewriting operation (enumerating what a subsequent repair would need consent for) SHOULD apply the same fail-closed posture, so an unusable baseline surfaces before the user is asked to approve anything.

---

## 11. Per-record CRDT merge

When two devices have concurrently edited the same block (vector clocks are incomparable), Secretary performs field-level last-writer-wins merge with a record-level "death clock" that makes the merge associative under arbitrary tombstone histories:

```
merge(local_block, remote_block) -> merged_block:
    assert local_block.block_uuid == remote_block.block_uuid
    assert vector_clocks_concurrent(local, remote)
    merged_records = {}
    for record_uuid in union(local.record_uuids, remote.record_uuids):
        l = local.records.get(record_uuid)
        r = remote.records.get(record_uuid)
        if l and not r:
            merged_records[uuid] = l
        elif r and not l:
            merged_records[uuid] = r
        else:
            merged_records[uuid] = merge_record(l, r)
    merged_block.records = merged_records
    merged_block.vector_clock = component_wise_max(local.vc, remote.vc)
    merged_block.vector_clock[merging_device] += 1
    return merged_block

merge_record(l, r) -> record:
    # 1. Death clock: the high-water mark of every tombstone observation
    #    on this record across both replicas. Always non-decreasing.
    merged_tombstoned_at_ms = max(l.tombstoned_at_ms, r.tombstoned_at_ms)

    # 2. Per-field LWW union with staleness filter.
    out_fields = {}
    for fname in union(l.fields, r.fields):
        lf = l.fields.get(fname)
        rf = r.fields.get(fname)
        if lf and not rf:    winner = lf
        elif rf and not lf:  winner = rf
        elif lf.last_mod > rf.last_mod: winner = lf
        elif rf.last_mod > lf.last_mod: winner = rf
        else:
            # last_mod tie — break by device_uuid lexicographically
            winner = (lf if lf.device_uuid < rf.device_uuid else rf)
        # Staleness filter: any field at or below the death clock has
        # been deleted by an observed tombstone. Drop it.
        if winner.last_mod > merged_tombstoned_at_ms:
            out_fields[fname] = winner
    return record_with_fields(out_fields, tombstoned_at_ms=merged_tombstoned_at_ms)
```

### 11.1 Per-record metadata merge

The pseudocode above pins the field-level merge core. The remaining record-level metadata follow these deterministic rules so the merge is total over well-formed inputs and remains commutative, associative, and idempotent.

| Field | Merge rule |
|---|---|
| `record_uuid` | Equal by precondition (records merge only when their UUIDs match). |
| `record_type` | Greater record-level `last_mod_ms` wins; on tie, the **lex-larger byte string** wins (compared as UTF-8 bytes). v1 writers SHOULD NOT change `record_type` after creation; the lex-larger tie-break only matters for adversarial / malformed inputs. **Overridden by §11.3** in the mixed-tombstone-wins outcomes. |
| `fields` | Per-field LWW per the pseudocode (`last_mod` greater wins; ties broken by `device_uuid` lexicographically). |
| `tags` | Greater record-level `last_mod_ms` wins; on tie, the **set union** of both sides' tags is taken (canonical-CBOR sort applied on encode). Set union is itself commutative, associative, and idempotent, so it preserves the global merge invariant when ties occur. **Overridden by §11.3** in the mixed-tombstone-wins outcomes. |
| `created_at_ms` | `min(l.created_at_ms, r.created_at_ms)` — the earliest creation observed across all replicas. |
| `last_mod_ms` | `max(l.last_mod_ms, r.last_mod_ms)`. |
| `tombstone` | Tombstone tie-break — see §11.3. |
| `tombstoned_at_ms` | `max(l.tombstoned_at_ms, r.tombstoned_at_ms)` — the *death clock*, the high-water mark of every tombstone observation. Monotone non-decreasing across merges; preserved across resurrection (a live edit after a tombstone keeps the prior `tombstoned_at_ms`). Drives the §11.3 staleness filter. |
| `unknown` (forward-compat) | Per-key. A key present in only one side is kept verbatim. A key present in both sides with differing values takes the **lex-larger canonical-CBOR-encoded value bytes**. v2 writers that need value-aware merging of new top-level keys MUST attach per-key CRDT metadata in the same shape as `RecordField` and bump the suite version. **Not subject to the §11.3 identity-metadata override** — the per-key lattice join applies on every outcome, including the mixed-tombstone-wins outcomes. See §11.3 for why. |

### 11.2 Per-block metadata merge

| Field | Merge rule |
|---|---|
| `block_uuid` | Equal by precondition. A `block_uuid` mismatch is a programmer error, not a mergeable conflict, and implementations MUST surface it as a typed error rather than attempting to merge. |
| `block_version`, `schema_version` | `max` of the two values. Both are monotonic version numbers that only increase across releases. |
| `block_name` | The **lex-larger byte string** wins (compared as UTF-8 bytes). v1 writers do not version `block_name`, so divergence here is rare; the deterministic rule keeps the merge commutative. |
| `records` | Per-record union + per-field LWW per the pseudocode. |
| `vector_clock` | If the two clocks are concurrent: component-wise max of the two, then `+1` for the merging device's component (a fresh entry is added when the merging device has none). If they are equal, or one dominates the other, no per-field merge runs: the merge adopts the dominating side whole, records and clock alike, and applies no tick. |
| `unknown` (forward-compat) | Per-key. A key present in only one side is kept verbatim. A key present in both sides with differing values takes the **lex-larger canonical-CBOR-encoded value bytes**. |

**N-way merge.** A merge that folds more than two copies of one block (the local copy plus two or more conflict copies) is one merge event, and its `vector_clock` is the component-wise max over every folded copy, ticked at most once. If that max equals the clock of one of the folded copies, that copy dominates or equals every other, the merge adopts it whole and applies no tick. Otherwise `+1` is applied once for the merging device. Whether the tick is applied therefore depends only on the set of folded copies, never on the order they are folded in: a rule keyed on whether some pairwise step was concurrent would tick a dominating copy folded after a concurrent pair and not the same copy folded first. Each step's clock relation is taken against the running max of the copies folded so far, never against a ticked intermediate, because the tick is an event no copy has observed. The manifest's vector clock (§10) is likewise ticked once per merge, however many conflict copies it folds.

**Writing a merge.** The block written for a merge carries the merged `block_name`, the merged `unknown` map and the merged `block_version` and `schema_version`, and the manifest's `BlockEntry.block_name` follows the merged name. Those two versions are the `max` only where the merge was concurrent; a merge that adopted one copy whole carries that copy's versions, even when a folded copy it dominates holds a higher one. A client writes the two versions as merged even when they exceed the versions it writes itself: writing its own would downgrade a later client's block. A merge that adopted one copy whole keeps that copy's clock only while the plaintext written is that copy's. If the client changes the merged records before writing them (in the reference implementation, a user's keep-local decision that restores a record a folded copy tombstoned), the block clock gets `+1` for the merging device, once, as any content write does (vault-format §6.5 step 2). Without that tick two devices would hold different plaintexts under one block clock, which the equal-clock invariant of vault-format §6.5.1 forbids, and each would keep its own copy on the next sync.

### 11.3 Tombstone tie-break and the death-clock staleness filter

For a pairwise merge where one side is tombstoned at record-level `last_mod_ms = T_d` and the other is live at `last_mod_ms = T_l`:

- The tombstone wins iff `T_d ≥ T_l`. This is the *tombstone-on-tie* rule: deletion is sticky.
- The merged record carries the tombstoning side's identity metadata (`tags`, `record_type`), empty `fields` per §6.3, and `last_mod_ms = max(T_d, T_l)`. **Identity-metadata override**: this rule overrides §11.1's per-field LWW for `tags` and `record_type` *only when one side is tombstoned and the other is live* and the tombstoning side wins (the `LocalTombstoneWins` and `RemoteTombstoneWins` outcomes). It does not apply when both sides are tombstoned (§11.1 LWW applies normally) or when both sides are live (§11.1 LWW with the staleness filter applies). The override exists so that a UI surfacing a tombstoned record (in a trash bin, undelete prompt, or audit log) reflects the deleter's view of the record — its `record_type` and its `tags` at deletion time, not a concurrent edit they never saw. The override is safe (associativity-preserving) for `tags` and `record_type` because each is whole-vector LWW with greater `last_mod_ms` winning, and on a `*Wins` outcome the tombstoning side has `T_d ≥ T_l`, so the override agrees with §11.1 LWW; subsequent merges with same-`last_mod_ms` tombstones either fall into `BothTombstoned` set-union (`tags`) or `BothTombstoned` lex-larger LWW (`record_type`), both of which are themselves CRDTs.
- **Record-level `unknown` is excluded from the override.** §11.1 specifies a per-key lattice join (lex-larger canonical-CBOR bytes on collisions, plus single-side preservation) that does not depend on `last_mod_ms`. A wholesale-take of the tombstoning side's `unknown` map would not agree with this per-key join, and would break CRDT associativity: a tombstone in one merge order can swallow the live side's keys, while a different merge order ((live, live) first, then tombstone) preserves them. `unknown` is forward-compat metadata that v1 clients do not render, so the "deleter's-view" UX rationale is weaker than for `tags`/`record_type` — a v2 client that needs to capture identity metadata at deletion time MUST add an explicit v2 field with proper CRDT semantics (e.g., per-key timestamps) rather than relying on `unknown`.
- When both sides are tombstoned, the merged record is tombstoned, `tags` / `record_type` / `unknown` follow record-level LWW per §11.1, and `fields` are empty.
- When both sides are live, the merged record is live and follows the per-field rules above (with the staleness filter described next).
- A live edit observed *strictly after* a tombstone (`T_l > T_d`) resurrects the record. This is intentional: the retention window in §11.4 ensures all devices have observed the deletion before tombstones are GC'd, so a post-deletion edit is a deliberate undelete.

**The death clock and the staleness filter.** Tombstone-wins-on-tie is per-pair deterministic, but without a record-level marker that propagates across replicas, a three-way merge can resurrect deleted fields in one ordering and not another (the tombstone information is "lost" when live wins over a tombstone in an early pairwise merge, then the live state is mixed with a stale-edit replica that never observed the tombstone). The `tombstoned_at_ms` field — the **death clock** — is the propagating marker that closes this gap.

Death-clock invariants:

- `tombstoned_at_ms ≤ last_mod_ms` always (the death clock cannot exceed the record's most recent edit).
- Newly created records: `tombstoned_at_ms = 0`.
- On tombstoning at time T: `last_mod_ms = T`, `tombstoned_at_ms = T`.
- On resurrection (live edit at `T_r > tombstoned_at_ms`): `last_mod_ms = T_r`, `tombstone = false`, `tombstoned_at_ms` is **preserved unchanged**.
- On merge: `merged.tombstoned_at_ms = max(local.tombstoned_at_ms, remote.tombstoned_at_ms)`. Monotone non-decreasing, lattice join.

**Staleness filter.** When the merged record is live, every field is checked against `merged.tombstoned_at_ms`: a field with `field.last_mod ≤ merged.tombstoned_at_ms` was edited at or before an observed tombstone and is therefore dead. Drop it. Fields with `field.last_mod > merged.tombstoned_at_ms` (post-resurrection edits) survive.

The staleness filter applies uniformly: in the `BothLive` outcome (where the field union runs through per-field LWW), in the `LocalTombstoneLost` / `RemoteTombstoneLost` outcomes (where the live side's fields would otherwise pass through unchanged), and trivially in tombstone-wins outcomes (where `fields` is already empty).

Tombstones are garbage-collected only after a configurable retention window (default: 90 days) to ensure all syncing devices have observed the deletion before the on-disk evidence is removed. Retention auto-purge (vault-format §7 step 5, #402) removes the trashed block's **ciphertext** once it is older than this window, but the `TrashEntry` **tombstone itself persists** in the signed manifest — the two have distinct lifetimes: the ciphertext is purged at the retention window, while tombstone GC (removing the `TrashEntry` entirely) is a separate, not-yet-implemented concern that must wait until every device has observed the deletion.

### 11.4 Concurrent value collisions and UI resolution

When the per-field LWW resolves a field where both sides held differing values, the LWW winner is the persisted value, but implementations MAY surface the field name and the loser's value to a UI for explicit user resolution. The on-disk record carries no `_conflicts` shadow in suite v1; conflict surfacing is a Rust API affordance returned by the merge primitives, not a wire-format feature. This keeps the merge total and the persisted record canonical regardless of whether a UI is present to consume the collision report.

The merge function must be **commutative**, **associative**, and **idempotent**. These properties are enforced by property-based tests in `core/tests/`.

### 11.5 Well-formedness invariants and the full-domain CRDT correctness

Well-formed records satisfy three invariants that the §11 merge relies on. Implementations SHOULD enforce them on the write path; the merge primitives canonicalise opportunistically but do not validate.

| Invariant | Justification |
|---|---|
| `tags` sorted lex and deduped before encode | §11.1's set-union output is always canonical; bit-identical commutativity (`merge(a, b) == merge(b, a)` over the entire `MergedRecord`) requires inputs in the same canonical form. |
| `last_mod_ms ≥ max(field.last_mod across fields)` | Real clients bump `last_mod_ms` on every field edit. The merge's tombstone-vs-live interaction reasons about record-level vs field-level timestamps and assumes the record clock at least as recent as any field clock. |
| `tombstoned_at_ms ≤ last_mod_ms`; equality when `tombstone = true` | The death clock cannot exceed the record's most recent edit. A currently-tombstoned record was tombstoned at its most recent edit, so the two are equal. |

**The merge is commutative, associative, and idempotent across the full record domain — including arbitrary tombstone histories and non-empty `unknown` maps.** The death clock (`tombstoned_at_ms`, §11.3) is itself a CRDT: `max` is a commutative-associative-idempotent lattice join, and the staleness filter is a function of the merged death clock alone, independent of merge order. The §11.3 identity-metadata override on `tags` and `record_type` is also associativity-preserving (see §11.3 for why); `unknown` is excluded from the override precisely so the per-key lattice join in §11.1 holds globally. Property-based tests in `core/tests/proptest.rs` certify the three properties on the full record domain (records with arbitrary `tombstone` values, arbitrary `tombstoned_at_ms`, arbitrary field counts and last-mods, populated `unknown` maps). Tombstone interactions are additionally exercised by the inline unit tests under `core/src/vault/conflict/`, the integration tests in `core/tests/conflict.rs`, and the §15 cross-language KAT replayed by both the Rust integration tests and `core/tests/python/conformance.py` Section 4.

### 11.6 Trash-list reconciliation (conflict-copy merge)

When two conflict copies of a vault are merged, their `trash` lists are reconciled by a block-level merge keyed by `block_uuid`. The merge is commutative, associative, and idempotent.

- **Union.** Every `block_uuid` present in any copy's `trash` appears in the merged `trash`. The merge never drops an entry.
- **Tombstone triple.** For a `block_uuid` present with differing `(tombstoned_at_ms, tombstoned_by, fingerprint)` triples, the merged entry keeps the triple that is greatest under the total order comparing `tombstoned_at_ms` ascending, then `tombstoned_by` ascending (16 bytes, lexicographic), then `fingerprint` with `None < Some(_)` and `Some` compared bytewise. The three fields are always taken together from the winning side — never mixed.
- **Purge marker.** `purged_at_ms` is merged independently and monotonically: the merged value is `Some` if either side is `Some`, taking the maximum milliseconds; `None` loses to any `Some`. A purged entry never un-purges.
- **Unknown map.** Merged per the §11.1 per-key rule (a key in one side kept verbatim; a key in both with equal value kept once; differing values take the lex-larger canonical-CBOR value bytes).

Because each field merge is a join over a total order and the key set is unioned, the reconciliation is commutative, associative, and idempotent.

**Live-vs-trash collision.** After reconciliation a `block_uuid` may be present in the merged `trash` while one or more of the folded manifests (the local one or any conflict copy) list it in `blocks`. A signed manifest requires `blocks` and `trash` to be disjoint. The collision is resolved from the folded manifests and the trashed file's signed header clock alone, so the result is the same whichever manifest is local:

- if the merged trash entry is purged (`purged_at_ms` is `Some`), **purge wins**: the block is removed from `blocks` and kept purged-in-`trash`. A permanent purge is terminal and beats a concurrent restore or edit.
- otherwise the entry's `fingerprint` names the trashed version. A live version is **covered** by it if it is that version (equal fingerprint), or if the trashed file's signed header clock equals or dominates the live version's `vector_clock_summary`: the device that trashed the block had seen it. If every live version is covered, **trash wins**: the block is removed from `blocks` and the entry kept. A trash entry carries no clock, so a copy that never saw the trash and a copy that restored the block concurrently with another write look alike; both hold only covered versions. A restore lost this way leaves the block in the trash, from where it can be restored again.
- otherwise some live version holds an edit the trashing device never saw, and **live wins**: the entry is dropped and the block stays live. Its versions are merged by §11.2 across the uncovered live versions and the trashed version, so the edits made before the trash are kept as well. A legacy entry with no `fingerprint` names no version, so live wins and there is no trashed version to merge.

The trashed file is `trash/<uuid>.cbor.enc.<tombstoned_at_ms>` (vault-format §7), or any block file whose fingerprint equals the entry's (a concurrent restore moves it back to `blocks/`). If the rule needs that file, because a live version has a different fingerprint, and the file cannot be read, the merge MUST NOT commit (§11.7). A merge that trashes a block reads none of its live versions, so it does not need the block's own file either, which the trashing device moved to `trash/`.

### 11.7 Completeness of a conflict-copy merge

**Superseded manifests.** A folded manifest whose vector clock equals or is dominated by another folded manifest's, the local one included, holds nothing that manifest lacks: every manifest write ticks the clock, so the dominating manifest was written after this one was observed. Its block versions are therefore covered, and its trash entries are not counted in the §11.6 union or as live versions in a collision (of two manifests with equal clocks, one is counted). This matters because sync tools leave old conflict copies in place, every later merge sees them again, and a trash entry carries no clock: counted, an old copy's entry would trash again a block a later restore brought back.

The merged manifest's vector clock covers every copy it folds, so a later sync does not offer those copies again: anything the merge leaves out of a copy is lost. Two rules follow.

- **A block new to the merging device is carried.** A block that a conflict copy lists in `blocks`, and that the local manifest lists in neither `blocks` nor `trash`, was created on a device the merging device has not yet merged with. The merged manifest lists it in `blocks`. Its versions are merged by §11.2 across the copies that hold it, the version in the block's own file standing in for the local side, and its `BlockEntry` keeps the `created_at_ms` of the copy entry it came from. (A block in the merged `trash` is reconciled by §11.6 instead. When live wins there, a block the local manifest does not list in `blocks` (it may be in its `trash`) is carried by this rule, with the trashed version among the versions merged.)
- **Every version the merge must cover is read.** A copy's version of a block needs merging unless the local version, or another version the merge reads, has a clock that equals or dominates the copy's. This holds for a block the local manifest lists as much as for a new one. If the block file holding a version that needs merging cannot be read, because it is missing, out of bounds or fails authentication, the merge MUST NOT commit. For a block new to the merging device, the version in the block's own file stands in for the local one, and its clock is the file's own signed header clock: that file can hold a version no manifest names yet. A cloud client can deliver a manifest before the blocks it names, so this is an ordinary transient state: the merge is retried once the file arrives, and nothing is written in the meantime.

---

## 12. Cipher-suite migration

A new suite (e.g., suite `0x0002` adopting different parameters) can coexist with v1 in the same vault on a per-block basis. To migrate a block:

1. Read the block under its current suite (e.g., suite `0x0001`).
2. Re-encrypt under the new suite, generating a new content key, new wraps, new nonce, and new signature.
3. Write the new block file (same `block_uuid`).
4. Update the manifest to reflect the new fingerprint.
5. Sign the new manifest under the **new** suite.

A vault is fully migrated when no block remains under the old suite. The old suite ID may be removed from a future client release, at which point any straggling old blocks become unreadable until migrated by a still-supporting client.

The Identity Bundle and Manifest themselves are upgraded as part of suite migration: their suite ID is recorded and can be advanced together when the user explicitly migrates.

---

## 13. CSPRNG usage

Secretary uses `getrandom` (OS-provided entropy) for all random values:

- Salts (Argon2id, AEAD nonces, identity bundle nonces).
- Symmetric keys (Identity Block Key, Block Content Keys, ephemeral wrap keys are HKDF-derived, not random).
- Asymmetric secret keys (X25519 sk, ML-KEM-768 sk, Ed25519 sk, ML-DSA-65 sk).
- Recovery mnemonic entropy.
- Vault UUID, contact UUID, block UUID, record UUID, device UUID.

The `getrandom` crate calls into the OS CSPRNG (`getrandom(2)` on Linux, `arc4random_buf` on macOS / iOS / BSD, `BCryptGenRandom` on Windows, `/dev/urandom` fallback). Failure of the OS CSPRNG is treated as a fatal error — Secretary refuses to operate.

Random numbers are *never* derived from non-OS sources (e.g., process state, time, the existing vault contents).

---

## 14. Constants and sizes summary

For convenience, all magic constants and sizes used in v1:

```
magic                       = 0x53454352  ("SECR" big-endian)
format_version (u16)        = 1
suite_id (u16)              = 1
vault_uuid                  = 16 bytes
device_uuid                 = 16 bytes
contact_uuid / user_uuid    = 16 bytes
block_uuid                  = 16 bytes
record_uuid                 = 16 bytes

argon2id_salt               = 32 bytes
argon2id_output             = 32 bytes
master_kek                  = 32 bytes
recovery_kek                = 32 bytes
identity_block_key          = 32 bytes
block_content_key           = 32 bytes

xchacha20_nonce             = 24 bytes
poly1305_tag                = 16 bytes

x25519_pk                   = 32 bytes
x25519_sk                   = 32 bytes
ml_kem_768_pk               = 1184 bytes
ml_kem_768_sk               = 2400 bytes
ml_kem_768_ct (encap)       = 1088 bytes
ml_kem_768_ss               = 32 bytes

ed25519_pk                  = 32 bytes
ed25519_sk                  = 32 bytes
ed25519_sig                 = 64 bytes

ml_dsa_65_pk                = 1952 bytes
ml_dsa_65_sk_expanded       = 4032 bytes (FIPS 204 expanded form; not stored on disk in v1)
ml_dsa_65_sk_seed           = 32 bytes   (FIPS 204 KeyGen seed xi; this is what §5 stores)
ml_dsa_65_sig               = 3309 bytes (FIPS 204 fixed; length-prefixed on disk for forward compatibility)

blake3_fingerprint_full     = 32 bytes
blake3_fingerprint_short    = 16 bytes  (used for human-displayed card fingerprint)
hkdf_sha256_output          = up to 8160 bytes; we always use 32

bip39_words                 = 24 (256-bit recovery mnemonic) or 12 (128-bit fingerprint)
```

---

## 15. Test vectors

Secretary's `core/tests/data/` directory contains golden vectors covering each construction in this document:

| File | Coverage |
|---|---|
| `argon2id_kat.json` | Argon2id with v1 parameters; password / salt / params / expected output. |
| `xchacha20poly1305_kat.json` | XChaCha20-Poly1305 with various nonce / aad / plaintext combinations. |
| `x25519_kat.json` | RFC 7748 test vectors. |
| `ml_kem_768_kat.json` | NIST FIPS 203 KAT subset for ML-KEM-768. |
| `ed25519_kat.json` | RFC 8032 test vectors. |
| `ml_dsa_65_kat.json` | NIST FIPS 204 KAT subset for ML-DSA-65. |
| `hkdf_sha256_kat.json` | RFC 5869 vectors. |
| `bip39_recovery_kat.json` | Mnemonic encoding / decoding round-trip and HKDF derivation. |
| `hybrid_kem_kat.json` | Full §7 wrap and decap with fixed inputs (deterministic — KEM ephemerality is faked via fixed seeds). |
| `hybrid_sig_kat.json` | Full §8 sign and verify with fixed inputs. |
| `card_fingerprint_kat.json` | §6.1 fingerprint and mnemonic encoding for fixed cards. |
| `golden_vault_001/` | A complete v1 vault: `vault.toml`, `manifest.cbor.enc`, `identity.bundle.enc`, one block, one contact card. With known password and recovery mnemonic. The Python conformance script (`core/tests/python/conformance.py`) decrypts this vault from the spec alone. |

A clean-room implementation passes by reproducing all vector outputs and successfully decrypting `golden_vault_001/`.
