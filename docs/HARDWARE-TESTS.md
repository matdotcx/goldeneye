# Hardware test script

Everything else in this repository is tested with software models of a hardware key: Chromium's virtual authenticator for the page, and a software CTAP2 device for the recovery tool. **None of it has been run against a real YubiKey.** This script is for the owner to run and report. Until then every row below is **untested**, and no browser or device is claimed to work.

Use dummy text throughout. Never type a real secret during these tests. Do not record serial numbers, names or locations in this file; firmware version and model are enough.

## What to record

For each run: date; key model and firmware (`ykman info`); operating system and version; browser and version; USB or NFC; result; and, on failure, the exact message shown.

## A. Create and open (per browser and operating system)

1. Build the kit (`OWNER-GUIDE.md`). Disconnect from the network. Start the helper.
2. Compute the SHA-256 of `goldeneye.html` with the computer's own tool (`shasum -a 256 goldeneye.html`; on Windows `certutil -hashfile goldeneye.html SHA256`) and confirm it equals the one published with the release. Confirm the helper printed the same value.
3. Create a vault with three keys named Key A, Key B, Key C and the text `DUMMY test 1`.
   - Expect a PIN prompt and a touch twice per key.
   - If a key has no PIN, expect the browser to offer to set one.
4. Save the file. Open it with A+B, A+C, B+C, and with one pair in the other order. Expect `DUMMY test 1` each time.
5. **Check a key** for each of A, B, C. Expect "This key works".
6. Open with Key A, then when asked for Key B insert Key C instead. Expect a refusal and no text. **Record whether the browser asked for Key C's PIN before refusing.** If it did, enter Key C's correct PIN, not Key B's: a browser that asks the wrong key for a PIN would otherwise spend one of that key's attempts. (The recovery tool checks the key silently first; whether each browser does is not known.)
7. Start to open with Key A and enter a deliberately wrong PIN **once**. Expect a refusal. Then enter the right PIN, to reset the key's counter. Do this on one key only.
8. Try to create a vault using the same physical key for two names. Expect "already enrolled".
9. Change the text to `DUMMY test 2` using A+B. Open the new file with C+A. Expect the new text and version 2.
10. Add a fourth key using A+B. Open with D+C.

## B. Cross-browser and cross-tool (the important one)

A vault must not depend on the browser that made it.

11. Open the file from step 4 in every other browser you intend to rely on, on every operating system you intend to rely on.
12. Run **Check a key** in Safari on macOS for one key. Record the result either way. Do not create vaults in Safari whatever the result; a pass here only tells us Safari now returns the same PRF output as the others.
13. Open the same file with the recovery tool (`RECOVERY-BY-HAND.md`, route B) on macOS and, if available, Linux, installing it from the kit's `recovery/wheels` with the network disconnected. Then start again with the wrong key inserted: expect "not the key this step needs" and **no PIN prompt**. If the tool instead prints "Could not confirm in advance", record it: that key or firmware does not answer the silent check.
14. Decrypt one share with `age` and `age-plugin-fido2prf` (route C, step 2). Expect a 33-byte file. Complete route C.

## C. The offline drill

15. Give a non-technical person the printed guide, a stick and two keys with their PINs. Disconnect the network. Say nothing. Note where they hesitate, and whether they reach the text. Note how the helper behaves on a Mac that has never run it (Gatekeeper: the guide's wording about System Settings has not been tried), on Windows (SmartScreen), and on a Linux desktop from a FAT-formatted stick, where double-clicking a program often does nothing.
16. On a computer with IPv6, start the helper and confirm the page loads at the address it prints. The helper refuses to use a port it can hold on only one of the two loopback addresses; that path has been tested in CI but not on macOS or Windows.

## Results

| # | Date | Key model / firmware | OS | Browser or tool | Transport | Result |
|---|---|---|---|---|---|---|
| A | | | macOS | Chrome | USB | **untested** |
| A | | | macOS | Firefox | USB | **untested** |
| A | | | macOS | Edge | USB | **untested** |
| A | | | Windows | Chrome | USB | **untested** |
| A | | | Windows | Edge | USB | **untested** |
| A | | | Windows | Firefox | USB | **untested** |
| A | | | Linux | Chrome or Chromium | USB | **untested** |
| A | | | Linux | Firefox | USB | **untested** |
| B12 | | | macOS | Safari (check only) | USB | **untested** |
| B13 | | | macOS | Recovery tool | USB | **untested** |
| B13 | | | Linux | Recovery tool | USB | **untested** |
| B13 | | | Windows (Administrator) | Recovery tool | USB | **untested** |
| B14 | | | macOS | age + age-plugin-fido2prf | USB | **untested** |
| C15 | | | | Offline drill, non-technical person | USB | **untested** |
| - | | | Any | NFC, phones, tablets | NFC | Not supported by design (`DESIGN.md` section 5) |

## Known things to watch for

- **Safari.** WebKit bug 311099: Safari 26.4 returned a wrong PRF output for USB and NFC keys. A wrong output is stable, so a vault made there would open there and nowhere else.
- **Firefox on macOS.** Mozilla bug 1985777 reported PRF failing; status unconfirmed.
- **YubiKey Bio.** Open PRF bug reports on Apple platforms.
- **PIN prompts.** Some browsers may ask for the PIN once per ceremony, others cache it briefly. Either is fine; an opening that asks for no PIN at all is a failure and must be reported.
- **Windows and the recovery tool.** Needs an Administrator terminal.
