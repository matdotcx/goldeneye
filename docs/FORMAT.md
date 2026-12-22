# Goldeneye vault format, version 1

This is the complete specification of a Goldeneye vault file. It is written so that someone with this document, the age specification and a hardware key library can open a vault without any of Goldeneye's code. Two independent implementations follow it: `src/vault.js` (the page) and `recovery/goldeneye_recover.py`. `test-vectors/v1/` holds files and every intermediate value for checking a third.

Nothing in a vault file is secret. The secrets are inside the hardware keys.

## 1. Standards used

| Part | Standard |
|---|---|
| Encrypted containers | age v1, <https://age-encryption.org/v1> (C2SP `age.md`), ASCII-armoured |
| Passphrase stanza | age `scrypt` recipient, same specification |
| Hardware stanza | `age-encryption.org/fido2prf`, as implemented by Typage (`age-encryption` on npm) and `age-plugin-fido2prf` (section 4) |
| Hardware secret | CTAP 2.1 `hmac-secret` extension; WebAuthn Level 3 `prf` extension |
| Threshold | Shamir's secret sharing over GF(2^8), byte-wise (section 5) |
| Identity strings | Bech32 (BIP 173, no length limit) over a CBOR sequence (section 3) |

## 2. The file

A vault file is UTF-8 JSON, at most 1 MiB, with exactly these members and no others:

| Member | Type | Meaning |
|---|---|---|
| `format` | string | `"goldeneye-vault"` |
| `version` | integer | `1` |
| `about` | string, at most 2000 characters | A note for a human who finds the file. Not interpreted. |
| `vault_id` | string | 32 lower-case hex digits, random, fixed for the life of the vault |
| `generation` | integer, 1 or more | Goes up by one each time the file is rewritten |
| `updated` | string | `YYYY-MM-DD`, date of the last rewrite |
| `threshold` | integer | `2` |
| `rp_id` | string | The WebAuthn relying party ID all keys are enrolled under, for example `"localhost"` |
| `keys` | array of 2 to 8 key entries | See below |
| `payload` | array of strings | An armoured age file, one line per string (section 6) |

A key entry is an object with exactly:

| Member | Type | Meaning |
|---|---|---|
| `label` | string | The name written on the physical key. 1 to 40 characters; letters, digits, space and `. _ ' ( ) # -` only; NFC; no leading or trailing space. Unique in the vault, ignoring case. |
| `identity` | string | An `AGE-PLUGIN-FIDO2PRF-1...` identity (section 3). Its RP ID must equal `rp_id`. Credential IDs are unique in the vault. |
| `share` | array of strings | An armoured age file, one line per string (section 4) |

An armoured age file is stored as the array of its lines: the first is `-----BEGIN AGE ENCRYPTED FILE-----`, the last is `-----END AGE ENCRYPTED FILE-----`, and each line between is 1 to 64 base64 characters. Joining the strings with newline characters and adding a final newline gives the armoured file exactly. Storing lines rather than one string lets a person copy a block out of the JSON by hand.

Readers must check `format` first, then `version`. A file with the right `format` and any other `version` is reported as "written by a different version", whatever else it contains. Everything else that does not match this section exactly is refused as damaged or altered. Readers must not guess or repair.

The outer members are **not authenticated**. Anyone can edit them. A copy of `vault_id`, `generation`, `updated`, `rp_id` and the key labels and identities is inside the encrypted payload, where it cannot be altered without two keys (section 6).

## 3. Identity strings

An identity names a credential; it is not a secret. It is the Bech32 encoding, in upper case, with human-readable part `AGE-PLUGIN-FIDO2PRF-`, of the concatenation of four CBOR items:

1. unsigned integer `1` (format version);
2. byte string: the credential ID (16 to 1023 bytes);
3. text string: the RP ID;
4. array of text strings: transport hints such as `"usb"`, `"nfc"` (may be empty).

Integers and lengths use the shortest CBOR encoding. Nothing may follow the fourth item.

## 4. Key entries: one share per hardware key

`share` is an age file whose plaintext is the 33-byte share (section 5) and whose header has exactly one stanza:

```
-> age-encryption.org/fido2prf <nonce>
<wrapped file key>
```

- `<nonce>` is 16 random bytes in unpadded base64.
- The wrapped file key is `ChaCha20-Poly1305(key = K, nonce = twelve zero bytes, plaintext = the 16-byte age file key)`, 32 bytes.
- `K = HKDF-Extract(SHA-256, salt = L, IKM = P1 || P2)`, that is, `HMAC-SHA-256(key = L, message = P1 || P2)`, where `L` is the 27 ASCII bytes `age-encryption.org/fido2prf`.
- `P1 = PRF(L || 0x01 || nonce)` and `P2 = PRF(L || 0x02 || nonce)`, each 32 bytes, obtained in one ceremony.

`PRF(x)` is the WebAuthn `prf` extension evaluated on the credential named by `identity`, **with user verification**:

- In a browser: `navigator.credentials.get` with `rpId`, `allowCredentials` containing only this credential, `userVerification: "required"`, and `extensions.prf.eval = {first, second}`.
- Over CTAP2 directly: `authenticatorGetAssertion` with the same RP ID and credential, a PIN/UV auth token, and the `hmac-secret` extension with salts `SHA-256("WebAuthn PRF" || 0x00 || x)` for each input. The authenticator returns `HMAC-SHA-256(CredRandomWithUV, salt)`.

Implementations must refuse an answer whose authenticator data does not have the user-verified flag (bit 2, value `0x04`) set. The authenticator holds a different secret for unverified requests; an output obtained without verification is simply a different, useless value.

Credentials are created non-discoverable (`residentKey: "discouraged"`), on a roaming authenticator (`authenticatorAttachment: "cross-platform"`), with `userVerification: "required"`, `extensions: {prf: {}}`, and with every identity already in the vault listed in `excludeCredentials`, so that one physical key cannot be enrolled twice.

This is the stanza defined by `age-encryption` 0.3.x and `age-plugin-fido2prf` (checked against their source at Typage commit `407bc3a`). A share file extracted from the vault should therefore be decrypted by `age -d -i <file containing the identity string>` with that plug-in installed. That has not yet been tried on hardware; see `docs/HARDWARE-TESTS.md`.

## 5. Shares

The vault secret `S` is 32 random bytes. It is split with Shamir's scheme, threshold 2, into 8 shares. A share is 33 bytes: 32 bytes `y`, then one byte `x`, with `x` in 1 to 255 and distinct across shares.

Arithmetic is in GF(2^8) with the AES reduction polynomial `x^8 + x^4 + x^3 + x + 1` (0x11B), applied to each byte of the secret independently: for byte `i`, `y[i] = S[i] + c[i]·x`, where `c[i]` is a random byte and `+` is XOR.

To recover `S` from two shares `(x1, y1)` and `(x2, y2)`: for each byte,

```
S[i] = y1[i]·x2/(x1 + x2)  +  y2[i]·x1/(x1 + x2)
```

This is Lagrange interpolation at zero. It is the layout and field used by `shamir-secret-sharing` (npm) and by HashiCorp Vault's `shamir` package.

The first N shares go to the N keys in order. The remaining shares are spares (section 6). Shares are not individually authenticated beyond the age file that carries them; a wrong share yields a wrong `S`, and then the payload does not decrypt.

## 6. Payload

`payload` is an age file with exactly one `scrypt` stanza. The passphrase is the 64 lower-case hex digits of `S`. Writers use work factor 10 (the passphrase has 256 bits of entropy, so scrypt is not what protects it); readers accept up to 20.

Its plaintext is UTF-8 JSON with exactly these members:

| Member | Meaning |
|---|---|
| `format` | `"goldeneye-payload"` |
| `version` | `1` |
| `vault_id`, `generation`, `updated`, `rp_id` | As in the outer file, at the time of writing |
| `keys` | Array of `{label, identity}`, as in the outer file without `share` |
| `spare_shares` | Array of unused shares, each 66 lower-case hex digits. `keys` plus `spare_shares` number at most 8. |
| `text` | The protected text, at most 64 KiB of UTF-8 |

After decrypting, a reader must:

1. refuse the file if the inner `vault_id` or `rp_id` differs from the outer one;
2. compare the inner `generation`, `updated` and `keys` with the outer ones; if they differ, show the text, warn that the file's description was altered, present the inner values as the true ones, and refuse to write a changed file based on this copy.

## 7. Writing

- **Create.** Generate `S`, split into 8 shares, enrol each key and wrap one share to it, write the payload with `generation` 1 and the unused shares as spares.
- **Change the text.** Open; write a new payload under the same `S` with `generation + 1`. Key entries are copied unchanged.
- **Add a key.** Open; enrol the new key; wrap the first spare share to it; append the entry; write a new payload with that spare removed and `generation + 1`.
- **Re-key.** Create a new vault. There is no in-place operation.

A writer must parse its own output with a strict reader before handing it to the user.

## 8. Security properties, and what they rest on

| Property | Rests on |
|---|---|
| The file alone reveals nothing | Every input to `K` passes through HMAC inside a hardware key; the secret key of that HMAC never leaves it |
| One key reveals nothing | One Shamir share is independent of `S` |
| Two keys open it | Section 5 |
| Nobody without two keys can write a file that opens | Wrapping a share needs the hardware key; writing a payload needs `S`. There is no public-key operation anywhere. |
| A key's PIN is needed | The verified and unverified hmac-secret outputs are unrelated, and readers check the flag |
| Not provided | Hiding the number or names of keys; hiding the length of the text; preventing rollback to an older genuine file; anything at all once two keyholders co-operate |

## 9. Test vectors

`test-vectors/v1/vectors.json` documents software "keys" whose hmac-secret keys are published, two vault files that open with every pair of them, a file whose payload was rolled back, and files that must fail with a stated error. For one file it lists, per key: the nonce, both PRF inputs, both hmac-secret salts, both outputs, `K`, the age file key and the share; and then `S`, the passphrase and the spare shares. `recovery/tests/test_vectors.py` recomputes each from the one before.

Vector files are never regenerated. A change that stops them opening is a format break and needs a new version number.
