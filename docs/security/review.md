# Adversarial review of the rebuilt code

> **WARNING: Goldeneye is a prototype. Do not use it to protect real secrets.** See the README.

After the page, the recovery tool and the helper were built, a reviewer with no part in building them was given the design, the format specification and the code, and asked to break them or show their claims to be overstated. This records what it found, what was done about each finding, and what was not fixed.

**What kind of review this was.** The reviewer was an automated agent, started with fresh context and with access only to the repository. It ran the tests, wrote and ran its own attack scripts, and reported. It is not the independent human review of the cryptography that the README's warning requires, and does not replace it. One review found one critical flaw; that is evidence that review works, not that nothing is left.

Reviewed: branch `claude/goldeneye-3-page` at commit `1040366`. Fixes: the commits on `claude/goldeneye-4-review`.

## Summary

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Critical | One keyholder could forge a vault that opened without warning, and then read later versions alone | Fixed |
| 2 | High | The tests would not have noticed the secret being written into the file; the page's PIN-verification check was untested | Fixed |
| 3 | Medium | The recovery tool sent the PIN to whichever key was plugged in, before checking it was the right one | Fixed in the tool; unknown for browsers |
| 4 | Medium | The page and the recovery tool disagreed about which files are valid | Fixed |
| 5 | Medium | "Offline with no browser" was overstated, and the kit did not match the design | Partly fixed; the remaining gap is stated |
| 6 | Low to medium | Wording in the guide and the page that misled | Fixed |
| 7 | Low | Plaintext lingering in a hidden field; no self-check on create; scrypt work factor; a test name | Fixed |
| 8 | Medium, not demonstrated | A local program holding the IPv6 loopback port could have its page shown under Goldeneye's address | Fixed; tested in CI only |
| 9 | Not demonstrated | Starting the helper on the day (Gatekeeper, Linux desktops) | Guide reworded; untested |

## 1. Forgery by one keyholder (critical, fixed)

**What was wrong.** The page passed unwrapped shares straight to the Shamir library's `combine`. A share is a point `(x, y)`; the secret is the value at `x = 0`. The library does not refuse a share that itself sits at `x = 0`, and combining such a share with any other returns its `y`, whatever the other share is.

**The attack.** The holder of one enrolled key and its PIN chooses a secret `S'`, wraps the share `(0, S')` to their own key, leaves every other entry in the file untouched, and writes a payload under `S'`. The reviewer did this with one key from the published test vectors. The forged file opened with that key and any other, with no warning; "Check a key" passed for every key. If the owner then changed the text through the forged file, the new file was sealed under `S'`, and the forger read it with no key at all.

**Why it mattered.** It broke two rows of the threat model: a single keyholder could make a forged vault open as if genuine, and through it could come to read text they were never meant to read alone. It is the same class of error as the prototype's, one level up: correctness rested on a property of a library that nobody had checked.

**The fix.**

- A share whose last byte is zero is refused when unwrapped, in both implementations, so that "Check a key" also fails for a poisoned entry.
- Before combining, both shares are checked again, and two shares at the same position are refused.
- On creating a vault, every share is checked for a non-zero and distinct position, and every pair is combined and compared with the secret, before anything is written.
- `docs/FORMAT.md` section 5 now states the rule as a security requirement, with the argument for why it is sufficient: with both positions non-zero and distinct, the result depends on the honest key's share with a non-zero coefficient, and a single keyholder does not have that share.
- The forged file is `test-vectors/v1/negative/forged-share-zero.json`. Both readers must refuse it. Unit tests cover position zero, equal positions, and a keyholder moving their share to other positions (which yields a secret they cannot predict, so their payload does not open).

**Not adopted.** The reviewer suggested also binding shares to the secret with a commitment inside each share file. This was considered and left out: a forger who can choose the secret writes the commitments too, so it adds nothing against this attack, and it would add an invented element to a format that otherwise has none.

**What remains.** Anyone who has held the vault secret can forge, and can read later versions of the same vault. That means two keyholders together, and any software that was running when the vault was open. This is inherent; it is now stated in `DESIGN.md` section 8, `FORMAT.md` section 8 and the owner's guide, with re-keying as the remedy.

## 2. Tests without teeth (high, fixed)

**What was wrong.** The reviewer changed a copy of the code to write the vault secret and all eight shares into the file in clear, and all 58 unit tests still passed: the test named "the file contains no key-derived value in the clear" searched only for two values and built half its haystack incorrectly. It then deleted both of the page's user-verification checks, and all 14 browser tests passed: Chromium's virtual key refuses an unverified request itself, so the page's check never ran. The design document cited that browser test as evidence for the check.

**The fix.**

- The leak test now lists every secret value that exists while a vault is made: the vault secret, all eight shares with and without their position byte, and for each key both hardware secrets, both PRF outputs, the stanza key and the age file key. It searches the file's text and the decoded age files for each, raw and in hex, base64, base64url and at shifted base64 alignments. It then tests its own search by planting each value in the file and requiring it to be found.
- `tests/unit/webauthn.test.mjs` runs the page's hardware code against a stand-in browser that answers as told: without the user-verified flag, with truncated data, from a different credential, with missing or short outputs. Each is refused with the right message.
- `tools/mutation-check.mjs` removes seventeen safety checks, one at a time, from a copy of the source and requires the unit tests to fail each time. It runs in CI. All seventeen are caught.
- The test that replays the prototype's attack is kept, since the brief asked for it, but its name and the design document now say that it would pass for almost any scheme and that the counterfeit-key and leak tests are the ones with teeth.
- The browser test is renamed to say that it shows the browser refusing.

## 3. A PIN sent to the wrong key (medium, fixed in the tool)

**What was wrong.** The recovery tool obtained a PIN token before asking the key whether it held the credential. With the wrong key plugged in, a correct PIN for the right key was a wrong PIN for the one present, and used up one of its eight attempts; the message blamed the PIN. The existing test claimed no attempt was spent, but supplied a PIN that happened to be right for the wrong key.

**The fix.** The tool now first sends a silent request (no touch, no PIN) naming the credential. A key that does not hold it is reported as "not the key this step needs", and is never sent a PIN. The test uses different PINs, and counts PIN attempts on the software device: none.

**Not fixed.** Whether Chrome, Firefox and Edge ask a wrong key for its PIN is not known, cannot be tested with a virtual key, and cannot be controlled from a web page. It is now a recorded step in `docs/HARDWARE-TESTS.md`. If a real key does not answer the silent request, the tool says it could not confirm the key and carries on; that too is in the test script.

## 4. Two readers, two opinions (medium, fixed)

**What was wrong.** The specification said readers accept exactly one form of file. The reviewer listed eleven kinds of input on which the page and the Python tool disagreed: a byte order mark, invalid UTF-8, duplicate members, `1.0` for `1`, long `about` text, labels using letters newer than one side's Unicode tables, reordered members inside the payload, and a text with a lone surrogate, which crashed the Python tool after both keys had been used.

**The fix.** There is now one valid sequence of bytes for a vault and one for a payload (`docs/FORMAT.md` sections 2.1 and 6). Each reader parses, validates, re-encodes in canonical form and refuses the input unless the bytes match. The kind of refusal is decided from the first two lines of the file, not from how a JSON parser happens to fail. Labels are judged by a fixed list of code point ranges, not by Unicode classes. The `about` text is a constant. The payload's scrypt work factor must be exactly 10.

`recovery/tests/test_differential.py` gives 4,325 altered files, including every case the reviewer listed, to both readers and requires the same verdict on each. They agree on all of them.

**What remains.** Agreement is shown on that corpus and on the vectors, not proved in general. The payload rules were tested with hand-made cases and vectors, not fuzzed across both implementations, because making a payload needs the secret.

## 5. Offline recovery, and the kit (medium, partly fixed)

**What was wrong.** The design said no route needed a network. The kit carried the recovery tool but not the Python packages it needs; the instructions for the standard-tools route installed whatever version of the plug-in was newest that day; the kit lacked the source and vectors the design said it held; three documents gave three Go versions; the README linked to this file before it existed.

**The fix.** The kit now carries the Python packages as wheels for Windows, Linux and Apple-silicon Macs, for Python 3.11 to 3.14, checked against `recovery/wheels.sha256`; CI installs the tool from the kit alone with the package index disabled and opens a vector with it. The kit carries the source it was built from, with tests and vectors. The plug-in version is pinned in the instructions. The version statements agree.

**Not fixed, and stated in the documents instead.**

- The recovery tool still needs a Python interpreter on the computer. The kit cannot carry one for every computer.
- The wheels fit today's Python versions. They will not fit a Python released some years from now. Refreshing the kit is part of the yearly check; a kit left for twenty years will have a recovery tool that needs a network to install.
- Intel Macs are not covered by the wheels.
- The standard-tools route needs `age`, Go, libfido2 and the plug-in, none of which is in the kit.

So the requirement "at least one route offline with no browser" is met only on a computer that already has a suitable Python. That is weaker than the design first claimed.

## 6. Wording that misled (fixed)

- An older genuine payload under a newer header opened with a message that the contents were genuine. It now says that this may be an out-of-date copy, shows both versions, and tells the reader to try other copies. A browser test checks the wording.
- "Check a key" showed the unauthenticated version number as if it confirmed something. It now says that the mark on the outside of the file is not protected. The design no longer lists it as a rollback measure.
- The guide said eight wrong PINs "in its whole life". The count is of consecutive wrong PINs.
- The guide named only two of the five helper programs.
- The guide compared the page's checksum with what the helper prints; the helper is on the same stick. It now says to use the computer's own `shasum` or `certutil`.

## 7. Smaller points (fixed)

- The text typed when creating or re-keying stayed in a hidden field until Finish was pressed. It is cleared as soon as the file is offered.
- Creating a vault now checks every pair of shares against the secret before writing.
- A file editor could set the scrypt work factor to 20 and make a reader spend seconds and a gigabyte before failing. Only 10 is accepted.
- The test named "truncation at every length" stepped by seven. It now tests every length.

## 8. The IPv6 loopback port (not demonstrated; fixed)

The helper bound `127.0.0.1` and, if it could, `[::1]`, ignoring failure on the second. A local program already listening on `[::1]:8642` would leave the helper serving IPv4 only; a browser that tries IPv6 first for `localhost` would then show that program's page at Goldeneye's address, where it could run the real key ceremonies. The reviewer's sandbox had no IPv6, so this came from reading the code.

The helper now finds out whether the computer has an IPv6 loopback at all, and if it has, refuses any port it cannot hold on both addresses, moving to another port. The test for this is skipped where there is no IPv6; it runs in CI. It has not been run on macOS or Windows.

The fallback in the printed guide, `python3 -m http.server --bind 127.0.0.1`, has the same weakness and is left as it is: it is a last resort for a technical helper, and the design already says that a program running on the keyholder's computer is outside what Goldeneye can defend against.

## 9. Starting the helper on the day (not demonstrated; untested)

Recent versions of macOS no longer offer the Control-click route past Gatekeeper that the guide described, and many Linux desktops will not run a program from a FAT-formatted stick by double-click. The guide now gives the System Settings route for macOS and points Linux users to the terminal fallback. None of this wording has been tried on a real computer. The helper binaries are not signed or notarised. This is in the recovery drill in `docs/HARDWARE-TESTS.md`, and is the part of the whole design most likely to stop a non-technical person.

## Other things recorded and not changed

- **Python packages in CI are pinned by version, not by hash.** The wheels that go into the kit are hash-checked; the test-only installation in CI is not.
- **`console.error` on an unexpected error.** The reviewer found no path by which secret material reaches it. Left in, because an unexplained failure with no trace is worse on the day.
- **The release workflow** published without running tests. It now runs the unit, Python and helper tests and the offline kit check first.

## What the review tried that held

Recorded so that a later reviewer need not repeat it, and can distrust it.

- With the file alone, or the file and one key: nothing recovered. Each credential wraps one file key under a fresh random nonce, so the all-zero ChaCha20 nonce is never used twice under one key. Spare shares exist only inside the payload. Adding a key and changing the text reuse nothing unsafely.
- A crafted file can make an honest key evaluate its PRF at a chosen nonce, but the output never leaves the honest page.
- Typage's own `WebAuthnIdentity` class decrypted all four vector shares, and the Go plug-in's source at 0.4.0 derives the same key.
- 4,023 mutated identity strings: both decoders agreed except on the byte order mark case, since fixed.
- Armour: re-wrapped lines, non-canonical padding bits and missing padding were refused alike by both.
- The page: all text from the file reaches the document through `textContent`; the built page's CSP is `default-src 'none'` with hashes and Trusted Types; state is cleared on choosing a new file, on starting again and on leaving the page.
- The helper: Host check, path handling, method filter and headers as described.
- The recovery tool: refuses to proceed unless exactly one device is present; one PIN attempt per ceremony; file names written by `extract` are sanitised.
- Supply chain: npm dependencies pinned exactly with integrity hashes; all GitHub Action commit hashes match their upstream tags.

## Still required before the warning can go

1. The hardware tests in `docs/HARDWARE-TESTS.md`, run by the owner on real keys.
2. A completed recovery drill by a non-technical person.
3. An independent review of the cryptography by a human who is qualified to give one.
