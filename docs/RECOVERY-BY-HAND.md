# Opening a vault without the page

For a technically able helper. Two routes, neither needing a browser, a network or any domain. Both talk to the hardware key directly over USB, sending the relying party ID recorded in the vault file as a plain string.

**Status: the cryptography of both routes is tested; the USB step is untested on real keys.** See `HARDWARE-TESTS.md`.

Before either: disconnect from the network. Plug in one key at a time. Never guess a PIN: a key locks permanently after eight wrong attempts.

## Route B: the recovery tool

`recovery/goldeneye_recover.py` is a single Python file that implements `FORMAT.md` independently of the page.

```bash
python3 -m venv venv
```

```bash
venv/bin/pip install -r recovery/requirements.txt
```

```bash
venv/bin/python recovery/goldeneye_recover.py open goldeneye-vault-XXXXXXXX-vN.json
```

It lists the keys, asks which one you are inserting, asks for its PIN (showing how many attempts the key has left), waits for a touch, and repeats for a second key. The text is printed on standard output; everything else goes to standard error.

Other commands: `check` (one key, reveals nothing), `info` (describe the file, no key needed), `extract` and `combine` (below).

Platform notes:

- **macOS.** With MacPorts: `sudo port install python313 py313-pip`. No special permission is known to be needed for USB FIDO access.
- **Linux.** The user needs access to the key's `hidraw` device; most distributions ship a udev rule for FIDO devices (package `libfido2` or `libu2f-udev`).
- **Windows.** Since Windows 10 1903, programs other than browsers may talk to FIDO keys directly only when run as Administrator. Run the terminal as Administrator, or prefer the page.

The installation step needs the network once. Do it in advance and keep the `venv` with the kit, or download the wheels into the kit with `pip download -r recovery/requirements.txt -d wheels` and install later with `pip install --no-index --find-links wheels -r recovery/requirements.txt`.

## Route C: standard tools only

This route uses none of Goldeneye's code for the cryptography. It needs:

- `age` 1.1 or later (<https://age-encryption.org>; MacPorts: `sudo port install age`);
- `age-plugin-fido2prf`, from the Typage repository: `go install filippo.io/typage/fido2prf/cmd/age-plugin-fido2prf@latest`. It needs Go and libfido2 (MacPorts: `sudo port install go libfido2`);
- something to combine two Shamir shares. The recovery tool's `combine` command does it; so does any implementation compatible with HashiCorp Vault's `shamir` package; so do the thirty lines in `FORMAT.md` section 5.

1. Split the vault file into its age files. This step is only JSON handling: each armoured block in the file is stored as a list of lines, and can equally be copied out with a text editor.

   ```bash
   python3 recovery/goldeneye_recover.py extract goldeneye-vault-XXXXXXXX-vN.json parts
   ```

   This writes `parts/share-<key>.age`, `parts/identity-<key>.txt` and `parts/payload.age`.

2. Decrypt two shares, one key at a time. The plug-in asks for the PIN and a touch.

   ```bash
   age -d -i parts/identity-key-a.txt -o share-a.bin parts/share-key-a.age
   ```

   ```bash
   age -d -i parts/identity-key-b.txt -o share-b.bin parts/share-key-b.age
   ```

   Each output is exactly 33 bytes.

3. Combine them into the payload passphrase (64 hex digits).

   ```bash
   python3 recovery/goldeneye_recover.py combine goldeneye-vault-XXXXXXXX-vN.json share-a.bin share-b.bin --print-passphrase
   ```

4. Decrypt the payload. `age` asks for the passphrase; paste it.

   ```bash
   age -d parts/payload.age
   ```

   The output is JSON; the `text` member is the protected text.

5. Delete `share-a.bin` and `share-b.bin`.

Steps 1, 3 and 4 are exercised by `recovery/tests/test_standard_tools.py` with the stock `age` command. Step 2 needs hardware.
