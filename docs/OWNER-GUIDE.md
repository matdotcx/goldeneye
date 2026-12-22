# Owner's guide

How to set a vault up, look after it, and change it. Read `DESIGN.md` first; this document assumes its decisions.

**Goldeneye is a prototype until the three conditions in the README are met. Use dummy text until then.**

## Before you start

- **Keys.** At least three hardware keys that support FIDO2 `hmac-secret` (YubiKey 5 series, firmware 5.2 or later). Three is the minimum that survives one lost key or forgotten PIN.
- **A PIN on each key.** If a key has no FIDO2 PIN, the browser asks you to set one during enrolment. Use a different PIN for each key. Write each one down and store it apart from its key. A PIN nobody can find in twenty years is the most likely way this fails.
- **A name on each key.** Short and neutral: "Key A". Write it on the key itself with a paint pen or a label that will last. Names are visible to anyone who has the vault file: no names of people or places.
- **A computer** with Chrome, Edge or Firefox, disconnected from the network. Do not create a vault in Safari.
- **The kit**, built from a tagged release (below).

## Build the kit

From a clean checkout of a tagged commit, with Node 22, Go 1.27.5 or later and Python 3.11 or later (MacPorts: `sudo port install nodejs22 npm10 go python313`):

```bash
npm ci
```

```bash
tools/make-kit.sh
```

This writes `release/goldeneye-kit/` and `release/SHA256SUMS`. Compare the checksums with those published with the release. The kit holds:

| File | What it is |
|---|---|
| `goldeneye.html` | The page |
| `goldeneye-helper-windows.exe`, `-mac`, `-mac-intel`, `-linux`, `-linux-arm64` | The helper that serves the page on localhost |
| `recovery/` | The recovery tool, and in `recovery/wheels` the Python packages it needs, so that it installs with no network |
| `docs/` | Format specification, design, recovery by hand, hardware tests, the security review, this guide |
| `source/` | The source this kit was built from, with its tests and test vectors |
| `recovery-guide.html` | The two-page guide. Print one per keyholder and fill in the blanks. |
| `SHA256SUMS` | Checksums of everything above |

Building the kit needs a network once, to fetch the Python packages; they are checked against `recovery/wheels.sha256`.

Copy the kit to one USB stick per keyholder, plus spares. Write the SHA-256 of `goldeneye.html` on each printed guide. The helper prints the same value when it starts, but the helper is on the same stick as the page, so anyone who could change one could change the other: the value on paper, checked with the computer's own `shasum` or `certutil`, is the one that counts.

## Create the vault

1. Disconnect from the network. Start the helper on the stick; the page opens at `http://localhost:8642/`.
2. Choose **Create a new vault**. Name the keys. Type the text.
3. Press **Start**. For each key in turn: insert it alone, press Continue, enter its PIN and touch it (this enrols it); press Continue, enter the PIN and touch it again (this gives it its share). Then remove it.
4. Save the vault file. Note its version (1) and the SHA-256 shown.
5. **Test before you trust it.** Open the vault with two keys. Use **Check a key** on every key. Then repeat one check in a second browser, and once with the recovery tool (`RECOVERY-BY-HAND.md`). A vault that has only ever been read by the browser that made it has not been tested.
6. Copy the vault file to every stick.

Do not keep the text anywhere else on that computer. Clear the clipboard if you used it.

## Hand out

Each keyholder gets: one key; a stick; a printed guide. Each PIN goes wherever you have decided PINs live, apart from its key. Consider giving one key, with its PIN and a stick, to a solicitor.

Tell the keyholders plainly: any two of them can open it at any time. Put a note with your will saying that the vault exists, who holds keys, and where a guide can be found.

## What opening the vault leaves behind

While a vault is open, the computer's memory holds the vault secret. The page forgets it when you finish, as far as a web page can. But a computer that was compromised at that moment could have kept it, and whoever has it can read every later version of the same vault without any key, and can write files that open. If you ever doubt a computer on which the vault was opened, re-key and change the secrets inside.

## Every year

See page two of the printed guide. In short: each keyholder runs **Check a key** and reports back; you open the vault once with two keys, rebuild the kit from the current release, refresh every stick, and confirm that at least three keys with known PINs still work.

To see how many PIN attempts a key has left (MacPorts: `sudo port install yubikey-manager`):

```bash
ykman fido info
```

## Changing things

| You want to | Do this | Needs |
|---|---|---|
| Change the text | Open the vault, "For the owner", **Change the text**. Save the new file (version goes up). Replace the file on every stick. | Any two keys |
| Add a key | Open, **Add a key**. Save, redistribute. | Any two keys and the new key |
| Replace a lost or dead key | Add a new key. The lost key's entry stays in the file; alone it is useless. | As above |
| Remove a key, or you suspect a key or PIN is compromised | Open, **Re-key into a new vault**, with every key you are keeping. Then change the secrets the vault protects, and store the new ones. | Every key being kept |

**Old copies of the file never stop working.** A removed key together with any other enrolled key still opens every old copy. Re-keying only helps if the secrets inside are changed as well. Likewise, when you change the text, old copies still show the old text: if the old text contained a passphrase, change that passphrase so the old copy is worthless.

A vault can hold eight keys over its lifetime. After that, re-key.

## If a key's PIN is forgotten or the key is locked

Do not guess. Eight wrong PINs in a row lock the FIDO2 function permanently (a correct PIN resets the count); the only way out is a reset, which destroys the credential and the key's share with it. Treat the key as lost: add a new key while you still have two that work.
