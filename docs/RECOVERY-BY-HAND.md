# Opening a vault without the page

For a technically able helper. Two routes, neither needing a browser or any domain. Route B needs no network if Python is already on the computer; Route C needs software that is not in the kit. Both talk to the hardware key directly over USB, sending the relying party ID recorded in the vault file as a plain string.

**Status: the cryptography of both routes is tested; the USB step is untested on real keys.** See `HARDWARE-TESTS.md`.

Before either: install what the route needs (below), then disconnect from the network. Plug in one key at a time. Never guess a PIN: a key locks permanently after eight wrong attempts in a row.

## Route B: the recovery tool

`recovery/goldeneye_recover.py` is a single Python file that implements `FORMAT.md` independently of the page.

It needs Python 3.11 to 3.14 and two packages. The kit carries those packages, in `recovery/wheels`, for Windows (64-bit Intel/AMD), Linux (64-bit Intel/AMD and ARM) and Apple-silicon Macs, so with Python present no network is needed. From the kit's folder:

```bash
python3 -m venv venv
```

```bash
venv/bin/python -m pip install --no-index --find-links recovery/wheels -r recovery/requirements.txt
```

```bash
venv/bin/python recovery/goldeneye_recover.py open goldeneye-vault-XXXXXXXX-vN.json
```

(On Windows the interpreter is `venv\Scripts\python.exe`.) The files in `recovery/wheels` are the ones listed with their SHA-256 in `recovery/wheels.sha256`. On an Intel Mac, or with a Python newer than the kit, leave out `--no-index --find-links recovery/wheels`: the packages are then fetched from the Python package index, which needs a network once. If the computer has no Python, it must be installed first; that is the one thing this route cannot carry with it.

The tool lists the keys, asks which one you are inserting, checks silently that the key plugged in is that one (a wrong key is never sent a PIN), asks for its PIN (showing how many attempts the key has left), waits for a touch, and repeats for a second key. The text is printed on standard output; everything else goes to standard error.

Other commands: `check` (one key, reveals nothing), `info` (describe the file, no key needed), `extract` and `combine` (below).

Platform notes:

- **macOS.** With MacPorts: `sudo port install python313 py313-pip`. No special permission is known to be needed for USB FIDO access.
- **Linux.** The user needs access to the key's `hidraw` device; most distributions ship a udev rule for FIDO devices (package `libfido2` or `libu2f-udev`).
- **Windows.** Since Windows 10 1903, programs other than browsers may talk to FIDO keys directly only when run as Administrator. Run the terminal as Administrator, or prefer the page.

CI builds the kit, installs the tool from the kit's wheels alone into a fresh environment with the package index disabled, and opens a test vector with it (`tools/check-kit-offline.sh`).

## Route C: standard tools only

This route uses none of Goldeneye's code for the cryptography. Nothing it needs is in the kit: it is for a specialist with a network and time, if Goldeneye's own code is lost or distrusted. It needs:

- `age` 1.1 or later (<https://age-encryption.org>; MacPorts: `sudo port install age`);
- `age-plugin-fido2prf`, from the Typage repository: `go install filippo.io/typage/fido2prf/cmd/age-plugin-fido2prf@v0.3.1`. That is the version the format was checked against; do not use `@latest`, which installs whatever is newest on the day. It needs Go and libfido2 (MacPorts: `sudo port install go libfido2`);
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
