# Goldeneye

> **WARNING: Goldeneye is a prototype. Do not use it to protect real secrets.**
>
> **Vaults made by the original prototype can be decrypted without either YubiKey.** Its encryption key was derived from the two keys' credential IDs and a salt, none of which is secret, and all of which were stored with the encrypted data. Its server API returned stored data without a login and did not verify the YubiKey signature on uploads. **If you stored anything real in that version, treat it as exposed and change it.** That code has been deleted from this branch.
>
> **The replacement in this repository has not been tested on real hardware keys, has not been through a recovery drill, and has not been reviewed by an independent human cryptographer.** Its security claims are backed by automated tests against software models only. An automated adversarial review of its first build found that the holder of one key could forge a vault that opened without warning; that and the review's other findings are fixed ([`docs/security/review.md`](docs/security/review.md)), but a design in which one review finds a flaw of that size has not yet earned trust. Until the owner removes this warning, store dummy text only.

Goldeneye holds a small amount of text, such as a password manager's master passphrase and instructions, so that **any two of N hardware keys can open it and one alone cannot**. It is meant to be opened once, possibly many years from now, by people who are not technical, with none of the owner's servers, domains or accounts still running.

It is one self-contained web page and one encrypted file. There is no server.

**It is not a dead man's switch.** Two keyholders can open the vault at any time, including while the owner is alive. Whether that is acceptable depends on who holds the keys. For many people a sealed letter with a solicitor is the better answer; [`docs/DESIGN.md`](docs/DESIGN.md) section 13 compares the options honestly.

## How it works

```mermaid
flowchart LR
    K1["Key A + PIN"] --> S1["share 1"]
    K2["Key B + PIN"] --> S2["share 2"]
    K3["Key C + PIN"] --> S3["share 3"]
    S1 & S2 -->|"any two"| SEC["vault secret"]
    S3 -.-> SEC
    SEC --> T["the text"]
```

- A random 32-byte secret is split into shares with Shamir's scheme, threshold two.
- Each share is encrypted in a standard [age](https://age-encryption.org) file to one hardware key, using a secret that the key computes internally (WebAuthn PRF, which is CTAP2 `hmac-secret`) and releases only after its PIN and a touch.
- The text is encrypted in an age file under the vault secret.
- The vault file contains nothing secret. Copy it anywhere.

Every ciphertext is a standard age file. The only thing Goldeneye adds is the two-of-N split, specified in [`docs/FORMAT.md`](docs/FORMAT.md).

## Three ways to open a vault

| Route | What it needs | For |
|---|---|---|
| The page, served on `localhost` by the bundled helper | A laptop or desktop with Chrome, Edge or Firefox | The keyholders |
| `recovery/goldeneye_recover.py` | Python 3.11 to 3.14 already on the computer; the kit carries the packages. Talks to the key over USB directly, with no browser. | A technical helper, or when browsers fail |
| `age`, `age-plugin-fido2prf` and a Shamir combine | Standard tools, which are not in the kit and must be obtained first | A specialist, if Goldeneye's code is lost or distrusted |

None needs a domain or the owner. The first needs no network at all; the second needs none if Python is present; the third needs one to fetch its tools. The keys are bound to the name `localhost`, so there is no domain that can lapse or be bought by someone else.

## What is proved, and what is not

| | |
|---|---|
| **Proved by tests in this repository** | No secret value of any kind (vault secret, shares, hardware outputs, wrapping keys, file keys) appears in a vault file, and keys presenting identical public data without the hardware secret open nothing. Every pair of N keys opens the vault and no single key does (N = 2 to 5, and in a real browser with virtual keys). The forgery by one keyholder that the review found is refused by both readers. Tampered, truncated, spliced, re-encoded and wrong-version files fail with a specific plain-language error. An independent Python implementation opens the same files and gives the same verdict as the page on over four thousand altered ones. The stock `age` command decrypts the payload. The page makes no network requests and stores nothing. The recovery tool installs from the kit with the package index disabled and opens a vector. The build is reproducible. Removing any one of seventeen safety checks makes the tests fail. |
| **Assumed** | That real YubiKeys and real browsers behave as the WebAuthn and CTAP specifications say, and as the software models used in the tests do. That the pinned libraries (`age-encryption`, `shamir-secret-sharing`, `@noble/*`, python `cryptography` and `fido2`) are correct. |
| **Not proved** | That there is no further flaw of the kind the review found. The review was automated and by one reviewer; the tests show the presence of the checks listed, not the absence of other holes. |
| **Untested** | Everything involving a real hardware key: every browser and operating system, the recovery tool's USB layer on real devices, `age-plugin-fido2prf` against these files, and the printed guide in the hands of a non-technical person. See [`docs/HARDWARE-TESTS.md`](docs/HARDWARE-TESTS.md). |

## Documents

| | |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | Threat model, construction, decisions and their arguments, residual risks, alternatives, open questions |
| [`docs/FORMAT.md`](docs/FORMAT.md) | The file format, complete enough to implement from |
| [`docs/OWNER-GUIDE.md`](docs/OWNER-GUIDE.md) | Setting up, the kit, the yearly check, adding and revoking keys |
| [`docs/guide/recovery-guide.html`](docs/guide/recovery-guide.html) | The two-page printed guide for keyholders |
| [`docs/RECOVERY-BY-HAND.md`](docs/RECOVERY-BY-HAND.md) | Opening a vault without the page |
| [`docs/HARDWARE-TESTS.md`](docs/HARDWARE-TESTS.md) | The manual test script for real keys, and its results (all untested so far) |
| [`docs/security/analysis.md`](docs/security/analysis.md) | What was wrong with the prototype, and how each point is answered |
| [`docs/security/review.md`](docs/security/review.md) | Adversarial review of the rebuilt code: findings, fixes, and what was left |
| [`test-vectors/v1/`](test-vectors/v1) | Vault files and every intermediate value, for other implementations |

## Building and testing

Needs Node 22, Go 1.27.5 or later and Python 3.11 or later. On macOS with MacPorts:

```bash
sudo port install nodejs22 npm10 go python313 py313-pip age
```

```bash
npm ci
```

```bash
npm run test:unit
```

```bash
python3 -m pip install -r recovery/requirements-dev.txt
```

```bash
python3 -m pytest recovery/tests
```

```bash
npx playwright install chromium
```

```bash
npm run test:e2e
```

```bash
tools/make-kit.sh
```

`tools/make-kit.sh` writes the kit and its `SHA256SUMS` to `release/`. The same commit and toolchain give the same bytes; CI builds twice and compares.

## Layout

| Path | |
|---|---|
| `src/vault.js`, `src/fido2prf.js`, `src/identity.js` | The cryptographic core. No DOM, no hardware; runs in Node for tests. |
| `src/webauthn.js` | The only code that talks to hardware keys from the page |
| `src/app.js`, `src/page.html`, `src/style.css` | The page |
| `helper/` | The localhost helper (Go, standard library only) |
| `recovery/` | The independent Python recovery tool and its tests |
| `tests/unit`, `tests/e2e` | JavaScript unit tests; browser tests with virtual hardware keys |
| `tools/` | Build, kit and test-vector scripts |

## Licence

No licence has been chosen yet. Until the owner adds one, the code is published for inspection only.
