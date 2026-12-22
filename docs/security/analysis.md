# Security analysis

> **WARNING: Goldeneye is a prototype. Do not use it to protect real secrets.**
>
> **The original prototype's vaults can be decrypted without either YubiKey**, and its server API returned stored data without a login. If you stored anything real with it, treat it as exposed and change it. See "What was wrong with the prototype" below.
>
> **The replacement described here has not been tested on real hardware keys, has not been through a recovery drill, and has not been reviewed by an independent human cryptographer.** Until the owner removes this warning, its security claims are claims.

The current design, threat model, residual risks and evidence are in [`../DESIGN.md`](../DESIGN.md). The file format is in [`../FORMAT.md`](../FORMAT.md). The findings of an adversarial review of the rebuilt code, and what was and was not fixed, are in [`review.md`](review.md).

## What was wrong with the prototype

Kept as a record. All of the code described here has been deleted.

| Finding | Detail |
|---|---|
| No secret in the key derivation | The vault key was `SHA-256(credentialID1 + credentialID2 + salt)`. Credential IDs and the salt were stored beside the ciphertext, in the browser and on the server. Anyone with a copy of the stored data could decrypt it. The YubiKey touch proved presence to the page and contributed nothing to the key. |
| Only the original pair could decrypt | Not any two of N. |
| Server never verified WebAuthn | `vault-api.php` issued a session token for any submitted string. |
| Unauthenticated reads and writes | Listing, download, vault and backup upload, and settings needed no token. CORS was `*`. |
| Shell and SSH key handling in the web tier | The API shelled out to `git` and generated and stored SSH keys. |
| Weak page hygiene | User verification "discouraged"; many `innerHTML` sinks; a CSP allowing inline scripts and three public CDNs; a stylesheet and admin link loaded from another site; a script (`admin-auth.js`) referenced but absent. |
| Documentation | Claimed protections that did not exist. No tests. |

## How the replacement answers each

| Prototype finding | Now |
|---|---|
| No secret in the key | Each share is wrapped under an HMAC computed inside the hardware key (WebAuthn PRF / CTAP2 hmac-secret) with the PIN verified. `tests/unit/regression.test.mjs` runs the old attack against all stored data and shows it fails. |
| Original pair only | Shamir two-of-N; every pair tested for N = 2 to 5. |
| Server flaws | There is no server. |
| Page hygiene | One self-contained file; `default-src 'none'` with script and style hashes; Trusted Types; no `innerHTML`; no storage; no requests. Tested in a browser. |
| Dependence on another site | None. |
| Unsupported claims | `DESIGN.md` section 12 maps each claim to a test, and says what is untested. |
