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

A vault file is UTF-8 JSON, at most 1 MiB, with exactly these members, in this order, and no others:

| Member | Type | Meaning |
|---|---|---|
| `format` | string | `"goldeneye-vault"` |
| `version` | integer | `1` |
| `about` | string | A note for a human who finds the file. In version 1 it is always exactly the text given in section 2.2, so that an altered note is refused. |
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
| `label` | string | The name written on the physical key. 1 to 40 code points from the list in section 2.3; no leading or trailing space. Unique in the vault, treating `A` to `Z` as equal to `a` to `z` and making no other equivalence. |
| `identity` | string | An `AGE-PLUGIN-FIDO2PRF-1...` identity (section 3). Its RP ID must equal `rp_id`. Credential IDs are unique in the vault. |
| `share` | array of strings | An armoured age file, one line per string (section 4) |

An armoured age file is stored as the array of its lines: the first is `-----BEGIN AGE ENCRYPTED FILE-----`, the last is `-----END AGE ENCRYPTED FILE-----`, and each line between is 1 to 64 base64 characters. Joining the strings with newline characters and adding a final newline gives the armoured file exactly. Storing lines rather than one string lets a person copy a block out of the JSON by hand.

### 2.1 One valid form

A vault has exactly one valid sequence of bytes. It is the UTF-8 encoding, with no byte order mark, of the JSON text in which:

- members appear in the order of the tables above;
- the indentation is two spaces per level, each member and each array element is on its own line, a colon is followed by one space, and lines end with a single line feed (the output of `JSON.stringify(value, null, 2)` in JavaScript, or `json.dumps(value, indent=2, ensure_ascii=False)` in Python);
- integers are written in decimal with no sign, fraction, exponent or leading zero;
- strings contain no escape sequences (none is ever needed, given the characters allowed);
- the text ends with one line feed after the closing brace.

A reader parses the JSON, validates every member, writes the value out again in this form, and refuses the file unless the result equals the input byte for byte. Duplicate members, other spacing, other number spellings, a byte order mark, carriage returns and invalid UTF-8 are therefore all refused. Readers must not guess or repair.

What kind of refusal to report is decided from the start of the file alone, so that two implementations cannot disagree because their JSON parsers differ:

1. If the bytes are more than 1 MiB: too large.
2. If the text is not valid UTF-8, or does not begin with exactly `{`, line feed, `  "format": "goldeneye-vault",`, line feed: not a vault file.
3. If the next line is not exactly `  "version": 1,`: if it is `  "version": N,` for a decimal integer N of one to nine digits, written by a different version; otherwise damaged or altered.
4. Anything else that fails: damaged or altered.

`recovery/tests/test_differential.py` gives some thousands of altered files to both implementations and requires the same verdict on each.

### 2.2 The `about` text

```
This is a Goldeneye vault. It holds a small amount of encrypted text. Any two of the hardware keys named below, each with its PIN, can open it; one key alone cannot. It is opened with the Goldeneye page or the Goldeneye recovery tool kept with this file. The format is public: see docs/FORMAT.md in the Goldeneye source.
```

### 2.3 Characters allowed in a label

A fixed list of code points, deliberately not a Unicode character class: classes change with each Unicode version, and two readers built years apart must agree.

- `A`–`Z`, `a`–`z`, `0`–`9`, space, and `. _ ' ( ) # -`
- U+00C0 to U+1FFF
- U+2C00 to U+2FFF
- U+3001 to U+D7FF
- U+F900 to U+FDCF
- U+FDF0 to U+FDFF
- U+10000 to U+3FFFF

No normalisation is applied or required. The list admits letters of most scripts. It also admits some combining marks and a few format characters inside those ranges; labels are only ever displayed as plain text, and the owner chooses them.

The outer members are **not authenticated**. Anyone can edit them. A copy of `vault_id`, `generation`, `updated`, `rp_id` and the key labels and identities is inside the encrypted payload, where it cannot be altered without two keys (section 6).

## 3. Identity strings

An identity names a credential; it is not a secret. It is the Bech32 encoding, in upper case, with human-readable part `AGE-PLUGIN-FIDO2PRF-`, of the concatenation of four CBOR items:

1. unsigned integer `1` (format version);
2. byte string: the credential ID (16 to 1023 bytes);
3. text string: the RP ID;
4. array of text strings: transport hints such as `"usb"`, `"nfc"` (may be empty).

Integers and lengths use the shortest CBOR encoding. Nothing may follow the fourth item.

## 4. Key entries: one share per hardware key

`share` is an age file whose plaintext is the 33-byte share (section 5), with a last byte that is not zero, and whose header has exactly one stanza:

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

This is the stanza defined by `age-encryption` 0.3.x and `age-plugin-fido2prf` (checked against their source at Typage commit `407bc3a`; the independent reviewer also decrypted every vector share with Typage's own `WebAuthnIdentity` class and read the 0.4.0 plug-in source as deriving the same key). A share file extracted from the vault should therefore be decrypted by `age -d -i <file containing the identity string>` with that plug-in installed. That has not yet been tried on hardware; see `docs/HARDWARE-TESTS.md`.

## 5. Shares

The vault secret `S` is 32 random bytes. It is split with Shamir's scheme, threshold 2, into 8 shares. A share is 33 bytes: 32 bytes `y`, then one byte `x`, with `x` in 1 to 255 and distinct across shares.

Arithmetic is in GF(2^8) with the AES reduction polynomial `x^8 + x^4 + x^3 + x + 1` (0x11B), applied to each byte of the secret independently: for byte `i`, `y[i] = S[i] + c[i]·x`, where `c[i]` is a random byte and `+` is XOR.

To recover `S` from two shares `(x1, y1)` and `(x2, y2)`: for each byte,

```
S[i] = y1[i]·x2/(x1 + x2)  +  y2[i]·x1/(x1 + x2)
```

This is Lagrange interpolation at zero. It is the layout and field used by `shamir-secret-sharing` (npm) and by HashiCorp Vault's `shamir` package.

The first N shares go to the N keys in order. The remaining shares are spares (section 6).

**A reader must refuse a share whose `x` is zero, and must refuse to combine two shares with the same `x`.** This is a security requirement, not tidiness. Position zero is where the secret itself sits: combining a "share" `(0, y)` with any other share gives `y`, whatever the other share is. The holder of a single key can decrypt and re-wrap their own entry, so without this rule they could set their share to `(0, S')` for an `S'` of their choosing, write a payload under `S'`, and produce a file that opens with their key and any other. With the rule, the result of combining always depends on the other key's share, which a single keyholder does not have: in the formula above, the coefficient of `y2` is `x1/(x1 + x2)`, which is zero only when `x1` is zero. An earlier draft of the page omitted the check; see `docs/security/review.md`, finding 1, and `test-vectors/v1/negative/forged-share-zero.json`.

Shares are not otherwise individually authenticated beyond the age file that carries them; a wrong share yields a wrong `S`, and then the payload does not decrypt.

## 6. Payload

`payload` is an age file with exactly one `scrypt` stanza. The passphrase is the 64 lower-case hex digits of `S`. The work factor is 10 (the passphrase has 256 bits of entropy, so scrypt is not what protects it), and readers refuse any other, so that an altered file cannot make a reader spend time or memory.

Its plaintext is UTF-8 JSON with exactly these members, in this order, in compact form: no spaces or line breaks outside strings, no byte order mark (`JSON.stringify(value)` in JavaScript; `json.dumps(value, separators=(",", ":"), ensure_ascii=False)` in Python). In strings, `"` and `\` are escaped with a backslash; line feed, carriage return, tab, backspace and form feed as `\n`, `\r`, `\t`, `\b`, `\f`; other characters below U+0020 as `\u00XX` with lower-case hex digits; nothing else is escaped. As for the outer file, a reader re-encodes what it parsed and refuses the payload unless the bytes are identical.

| Member | Meaning |
|---|---|
| `format` | `"goldeneye-payload"` |
| `version` | `1` |
| `vault_id`, `generation`, `updated`, `rp_id` | As in the outer file, at the time of writing |
| `keys` | Array of `{label, identity}`, as in the outer file without `share` |
| `spare_shares` | Array of unused shares, each 66 lower-case hex digits, none ending in `00`, no two ending in the same two digits. `keys` plus `spare_shares` number at most 8. |
| `text` | The protected text, at most 64 KiB of UTF-8. It must be well-formed Unicode: a lone surrogate is refused. |

After decrypting, a reader must:

1. refuse the file if the inner `vault_id` or `rp_id` differs from the outer one;
2. compare the inner `generation`, `updated` and `keys` with the outer ones; if they differ, show the text, present the inner values as the true ones, and refuse to write a changed file based on this copy. If `generation` or `updated` differ, the reader must say that this may be an out-of-date copy: an older genuine payload placed under a newer header looks exactly like this.

## 7. Writing

- **Create.** Generate `S`, split into 8 shares, check that every share has a non-zero `x`, that the `x` values are distinct and that every pair of shares gives back `S`, enrol each key and wrap one share to it, write the payload with `generation` 1 and the unused shares as spares.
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
| Nobody who has never held `S` can write a file that opens with two keys | Writing a payload needs the secret that two honest shares combine to. One keyholder can replace their own share, but (section 5) cannot make the combination come out to a value they know. There is no public-key operation anywhere. |
| Not provided: protection against a former opener | `S` exists in the memory of whatever page or tool opened the vault. Software that kept it, or two keyholders together, can write new files that open, and read later generations of the same vault without any key. Re-keying after any doubt is the remedy. |
| A key's PIN is needed | The verified and unverified hmac-secret outputs are unrelated, and readers check the flag |
| Not provided | Hiding the number or names of keys; hiding the length of the text; preventing rollback to an older genuine file; anything at all once two keyholders co-operate |

## 9. Test vectors

`test-vectors/v1/vectors.json` documents software "keys" whose hmac-secret keys are published, two vault files that open with every pair of them, a file whose payload was rolled back, a file whose payload was re-sealed, and files that must fail with a stated error, including the single-keyholder forgery of section 5 and one file for each departure from the one valid form. For one file it lists, per key: the nonce, both PRF inputs, both hmac-secret salts, both outputs, `K`, the age file key and the share; and then `S`, the passphrase and the spare shares. `recovery/tests/test_vectors.py` recomputes each from the one before.

Vector files are never regenerated. A change that stops them opening is a format break and needs a new version number. (The rules of sections 2.1, 2.3, 5 and 6 were tightened after the independent review and before any release; the positive vectors written before that still open unchanged, the expected error of one negative vector changed, and new negative vectors were added by `tools/make-negative-vectors.mjs`.)
