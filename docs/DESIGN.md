# Goldeneye: design

Status: proposed, and built against in the pull requests that follow. Reviewed once by an independent automated reviewer, whose findings changed sections 2, 6, 7, 8 and 12 (see `docs/security/review.md`). Not yet approved by the owner, not yet tested on real hardware, not yet reviewed by an independent human cryptographer. The prototype warning in the README stands until all three have happened.

This document replaces the design of the prototype entirely. Nothing of the prototype's cryptography, server or storage is kept.

## 1. Purpose and the day that matters

Goldeneye holds a small amount of text, chiefly a password manager's master passphrase and instructions. Any two of N enrolled hardware keys open it; one alone does not. It will probably be used once, perhaps decades from now, by bereaved, non-technical people, with the owner gone and the owner's server, domain and accounts possibly gone too.

Three claims define "works":

1. Nobody can recover the plaintext without two enrolled keys, even with every stored file, the source code and full control of any server.
2. Two keyholders can recover it with none of the owner's infrastructure running.
3. Both are demonstrated by tests.

Goldeneye is **not a dead man's switch**. Two keyholders can open the vault at any time, including while the owner is alive. The only thing that stops them is that it takes two of them. If the owner needs "not before my death", that has to come from who holds the keys (for example a solicitor holding one), not from this software.

## 2. Threat model

In scope:

| Adversary | Has | Must not be able to |
|---|---|---|
| Finder of a file copy | Every copy of the vault file, the source, any server it was ever on | Learn anything about the text |
| Single keyholder, or thief of one key | The file, one key, possibly its PIN | Learn anything about the text, or write a file that opens with their key and someone else's |
| Thief of two keys without PINs | The file, two keys | Open the vault (limited by the keys' eight-attempt PIN counter) |
| Network attacker, or future owner of any domain | Control of anything served over the network | Obtain the text or any key-derived secret |
| Editor of the file | Write access to a copy, and at most one key | Make a forged vault open as if genuine |
| Future cryptanalyst | A copy of the file, decades, possibly a quantum computer | Open it (within the limits in section 11) |

Out of scope, stated plainly:

- **Two colluding keyholders.** That is the access policy, not an attack.
- **Malware on the computer used to open the vault.** It sees the plaintext. Nothing in a web page can prevent that.
- **A modified page that the keyholders choose to run.** Section 9 covers how they avoid this; it cannot be made impossible.
- **Destruction.** Anyone who can delete every copy of the file, or destroy N-1 keys, destroys the vault. Copies are cheap; make several.
- **Rollback to an older genuine file.** It cannot be prevented without online state; section 8 covers what is done instead.
- **Coercion** of keyholders.

## 3. Decisions on the owner's starting position

| Default proposed by the owner | Decision |
|---|---|
| No server | Kept. The PHP API, git backup, SSH key handling and admin panel are deleted, not repaired. |
| Secrets from the hardware via WebAuthn PRF or PIV | Kept: PRF (CTAP2 hmac-secret). PIV is rejected for the reasons in section 10. |
| A random data key encrypts the vault; the keys protect it | Kept. |
| Established formats, audited libraries, no invented primitives | Kept. Every ciphertext in the file is a standard age file. The only composition added is "split the secret with Shamir, wrap each share to one key", specified in `docs/FORMAT.md`. |
| Two independent recovery routes, one offline with no browser | Kept, with a third added. See section 7. |
| Hosted page | **Overturned as the default.** The page is served from `localhost`, and the credentials are bound to the RP ID `localhost`. Argument in section 5. Hosting remains possible and is the owner's choice (question Q3). |

## 4. Construction

```mermaid
flowchart TD
    S["secret: 32 random bytes"] -->|"Shamir split, threshold 2, 8 shares"| SH["shares 1..N to keys<br/>shares N+1..8 kept as spares"]
    SH -->|"share i in an age file,<br/>fido2prf stanza to key i"| KF["N key entries in the file"]
    S -->|"hex(secret) as age passphrase<br/>(scrypt stanza)"| P["payload age file:<br/>text + authenticated description<br/>+ spare shares"]
    KF --> F["one vault file (JSON)"]
    P --> F
```

Opening:

```mermaid
flowchart TD
    A["Choose the vault file"] --> B["Pick the name on the first key,<br/>insert it, enter its PIN, touch it"]
    B --> C["Key evaluates its PRF with user verification;<br/>page unwraps share 1"]
    C --> D["Same with a second, different key:<br/>share 2"]
    D --> E["Combine two shares: secret"]
    E --> G["Decrypt payload with the secret"]
    G --> H{"Decrypts and matches<br/>the file's description?"}
    H -->|yes| I["Show the text"]
    H -->|no| J["Refuse, say the copy is damaged<br/>or altered, try another copy"]
```

The parts, all existing and specified elsewhere:

- **Hardware secret.** Each key holds a non-discoverable FIDO2 credential created with the `hmac-secret` extension. The WebAuthn `prf` extension evaluates HMAC-SHA-256 inside the key over a salt the page supplies. The output never exists outside the key except as the answer to an evaluation that needed the key, its PIN and a touch.
- **Share wrapping.** The `age-encryption.org/fido2prf` stanza, exactly as defined by Typage (`age-encryption`, by the author of age) and its companion `age-plugin-fido2prf`. A fresh 16-byte nonce per file, two PRF evaluations in one ceremony, HKDF-Extract, ChaCha20-Poly1305. Goldeneye uses Typage for all age framing but supplies its own small WebAuthn glue, because Typage's WebAuthn classes are still marked experimental, cannot check the user-verification flag in the response, and offer no way to inject a test authenticator. The bytes produced are the same.
- **Threshold.** Shamir's scheme over GF(2^8), from `shamir-secret-sharing` 0.0.4 (Privy; zero dependencies; audited by Cure53 and Zellic in 2023, before the current patch release). Shares use the same layout and field as HashiCorp Vault's implementation. One share is information-theoretically independent of the secret.
- **One key, one share.** Credential IDs differ on every enrolment, so the file alone cannot show that one physical key was enrolled twice, which would give that key two shares. Enrolment therefore passes every credential already in the vault as `excludeCredentials`; a key that holds one of them refuses. Tested in the browser. An owner who bypasses the page can still defeat their own vault this way.
- **Payload.** An age file with a scrypt passphrase stanza, the passphrase being the 64 hex characters of the secret. This is symmetric from end to end, so nobody without the secret can produce a payload that decrypts; that is age's documented property for passphrase files. The scrypt work factor is deliberately low (2^10), because the passphrase already has 256 bits of entropy.

Nothing in the file is secret. Credential IDs, nonces and salts are public by design; the test suite includes the prototype's attack and a stronger structural check to show that they are not enough (section 12).

### Why threshold sharing and not pairwise wrapping

| | Pairwise (one wrap per pair) | Shamir 2-of-N (chosen) |
|---|---|---|
| Wraps for N keys | N(N-1)/2 | N |
| Key ceremonies to create (N=3 / 4) | 6 / 12 | 3 / 4 |
| Add a key | **Every** existing key present, since PRF wrapping is symmetric | Any two existing keys, plus the new one |
| Lose a key | Nothing to do | Nothing to do |
| Extra code | None beyond age | One audited ~250-line library |
| Standard-tool recovery | `age -d` twice, nested | `age -d` per share, then a Shamir combine |

Pairwise wrapping could avoid "all keys present" only by deriving a public key per hardware key, which makes the whole file forgeable by anyone and is not post-quantum. Shamir keeps everything symmetric.

Adding a key without all keys present needs a new share on the same polynomial. Rather than write finite-field interpolation by hand, the vault is split into eight shares at creation; the unused ones are stored inside the encrypted payload. Whoever can read them already holds the secret. A vault can therefore hold at most eight keys in its lifetime before it must be re-keyed.

## 5. RP ID: what happens when the domain lapses

A PRF credential answers only for the RP ID it was created under. In a browser, that means a page whose origin matches. Two consequences:

- If the credentials were bound to a domain and the domain lapsed, the browser route would be dead.
- If someone else bought the domain, they could serve a page that asks for the keys, and the browser would allow it. A keyholder who followed an old link would hand over the text.

So the RP ID is **`localhost`**, and the page is served from the keyholder's own computer:

- No domain exists to lapse or be bought. No remote website can ever present the RP ID `localhost`, so no remote site can evaluate these credentials at all. The WebAuthn specification explicitly permits `http://localhost` on any port.
- The page is a single file kept with the vault file. A small helper program (Go, standard library only, about 150 lines) serves it on `127.0.0.1` and opens the browser. `python3 -m http.server` does the same job if the helper will not run.
- The cost: phones and tablets cannot run a local server, so they cannot open a `localhost` vault. A laptop or desktop is needed. See question Q3.

The RP ID is not a secret and is not what protects the vault. Outside a browser the RP ID is simply a string sent to the key: the recovery tool (section 7, route B) and `age-plugin-fido2prf` both pass the recorded RP ID over CTAP2 directly, and neither needs a domain, a certificate or a network. The file records the RP ID, and every key entry carries it again inside its identity string.

The page itself is RP-agnostic: it records whatever hostname it was served from when the vault was created, and refuses to open a vault from a different one, with a message saying which. A hosted deployment therefore remains possible without code changes; it just inherits the two problems above.

Residual: any program on the keyholder's computer that can serve a page on any `localhost` port can ask for the same credentials. It still needs the key inserted, the PIN typed and a touch. That is the same power any local program already has by talking to the key over USB.

## 6. User verification, PINs and lockout

hmac-secret keeps two secrets per credential: one used when the user was verified (PIN), one when not. The two outputs are unrelated. The WebAuthn specification says the user-verified one must be used for PRF, "overriding the UserVerificationRequirement if necessary", and browsers differ in how they apply that when a key has no PIN yet.

Decision: **user verification is required, always.**

- Every WebAuthn call sets `userVerification: "required"`.
- The page checks the UV bit in the authenticator data of every response, at enrolment and at opening, and refuses to continue without it. A secret derived without UV is never used for anything.
- The recovery tool always obtains a PIN token before asking for hmac-secret.
- Tests: a key answering without UV gets a different output and cannot open the vault (unit); the page's check of the flag is tested against a stand-in browser that returns answers without it (unit, `tests/unit/webauthn.test.mjs`); a virtual authenticator with UV switched off is refused by Chromium itself (browser). The browser test alone does not reach the page's check, a gap the review found.
- The recovery tool first asks the key, silently and without a PIN, whether it holds the credential. A key that does not is never sent a PIN, so typing the right PIN into the wrong key costs nothing. Whether browsers do the same on a wrong key is not known and is in the hardware test script.

The alternative, no PIN, is worse than it looks. A key with no PIN yields the non-UV secret. The first time any website asks that key for user verification, the browser makes the holder set a PIN, after which browsers return the UV secret and the vault silently stops opening. Requiring UV from the start is the only choice that stays stable.

What a PIN adds: a thief needs the PIN as well as the key, and has eight guesses.

What a PIN costs, and how it is handled:

- **Forgetting.** A forgotten PIN is the most likely way this system fails. PINs must be written down. Recommended: each keyholder keeps the PIN in writing, somewhere other than where the key is kept; the yearly check (below) exercises it.
- **Lockout.** A YubiKey allows eight wrong PINs in a row (three per insertion); a correct PIN resets the count. After that the FIDO2 application is blocked and only a reset restores it; a reset destroys the credential, and that key's share is gone for good. **This is why N should be at least 3**: two-of-two has no margin for one forgotten PIN, one lost key or one dead key.
- **Yearly check.** The page has a "check a key" function: one key, its PIN and a copy of the file, proved to work together, revealing nothing (one share carries no information). Each keyholder can do this alone, at home. It tests the key, the PIN, the file copy and the browser in one go.

## 7. Recovery routes

| | Route A: the page | Route B: recovery tool | Route C: standard tools by hand |
|---|---|---|---|
| What | `goldeneye.html` served on localhost | `recovery/goldeneye_recover.py` | `age`, `age-plugin-fido2prf`, any Vault-compatible Shamir combine |
| Talks to the key through | The browser's WebAuthn | CTAP2 over USB directly (python-fido2) | CTAP2 directly (libfido2) |
| Needs a browser | Yes | No | No |
| Needs a network or a domain | No | No, if Python 3.11 to 3.14 is already on the computer: the kit carries the packages it needs for Windows, Linux and Apple-silicon Macs. Otherwise Python or the packages must be fetched once. | Not to run. The tools themselves are not in the kit and must be obtained first. |
| Shares code with route A | - | None: independent Python implementation of every step | None of Goldeneye's code at all |
| For whom | The keyholders | A technically able helper | A specialist, if Goldeneye's own code is lost or distrusted |
| Tested here | Yes, in Chromium with virtual authenticators | Cryptography yes, against the same vault files; the USB layer only against a software model | Payload step yes (`age` CLI decrypts it); share step needs hardware |

Routes B and C exist because browser support for PRF on security keys is recent and uneven (section 11), and because a design whose only reader is a web page is one browser regression away from being unreadable.

All three routes depend on the same credential on the same key. They are independent in software, not in hardware. A hardware-independent route would need a second applet (PIV) on each key; section 10 explains why that was not taken.

**What "offline, with no browser" does and does not mean.** Route A needs only the kit and a browser. Route B needs a Python interpreter, which the kit cannot sensibly carry for every computer; given one, everything else comes from the kit, and CI installs and runs it that way with the package index disabled. The wheels are built for today's Python versions and will not fit a Python released years from now, so this route also ages, and refreshing the kit is part of the yearly check. Route C is a fallback for a specialist with time and a network. This is weaker than "nothing but the stick", and is stated here rather than glossed.

**The kit.** What a keyholder actually holds: the hardware key; a written PIN kept apart from it; and a USB stick (or several) containing the vault file, `goldeneye.html`, the helper program for macOS, Windows and Linux, the recovery tool with its Python packages, the source the kit was built from with its tests and test vectors, and the two-page printed guide. Software rots; the yearly check includes replacing the stick's contents with the current release. The cryptographic material never needs to change for this.

## 8. Key lifecycle

| Event | What must be present | What happens |
|---|---|---|
| Create | Every key | Each key is enrolled (PIN and touch twice: create the credential, then wrap its share). |
| Open | Any two keys | - |
| Change the text | Any two keys | Payload re-encrypted under the same secret; generation number goes up. Absent keys keep working. Distribute the new file to everyone. |
| Add a key | Any two existing keys, and the new key | The new key wraps a spare share. Existing entries are untouched. |
| A key is lost, broken or PIN-locked | Nothing | The remaining keys still work. If fewer than three working keys remain, add a key soon. |
| Replace a key | As "add", then optionally re-key | - |
| Revoke a key, or respond to a suspected compromise | **Every key being kept** | Re-key: open the vault, create a new vault (new secret, new shares) with the kept keys, and **change the secrets stored in it**. |

**Revocation cannot reach old copies.** Removing a key's entry from the file, or re-keying, does nothing to copies of the old file that already exist. A revoked key plus any one other enrolled key opens any old copy for ever. The only real revocation is to change what the vault protects (for example the password manager's master passphrase) and store the new value in a re-keyed vault. The page says this at the point of re-keying.

**Substitution and rollback.**

- *Forgery.* Every wrap is symmetric, so creating a share entry needs the hardware key and creating a payload needs the secret. A single keyholder can replace their own share, so the format must make sure that does not let them choose the secret: readers refuse a share at position zero and two shares at the same position (`docs/FORMAT.md`, section 5). The first build of the page lacked that check, and the review used it to forge a vault with one key; the forged file is now a test vector that both readers refuse. With the check, someone who has never held the vault secret and alters a file can only make it fail, which they could do anyway by deleting it.
- *Former openers.* The vault secret exists in the memory of the page or tool whenever the vault is open. Software that kept it could later write files that open, and read later versions of the same vault with no key. So can two keyholders together. This is inherent in the construction, and is the reason to re-key after any doubt about a computer the vault was opened on.
- *The description is checked.* The file's outer fields (key names, generation, date) are plain JSON. A copy of them is inside the encrypted payload. After decryption the page compares the two; on a mismatch it shows the text with a warning, trusts the inner copy, and refuses to write changes from that file.
- *Rollback.* An attacker who can replace a keyholder's copy with an older genuine one cannot be detected by the file alone. Mitigations: the authenticated generation number and date are shown on opening, with a plain warning that the copy may be out of date whenever they disagree with the outside of the file; the owner writes the current generation on the printed guide; "check a key" shows only the unauthenticated number on the outside of the file and says so, and is not a rollback check; every keyholder holds their own copy, so an attacker must replace all of them; and when a secret in the vault is changed, the old value should stop working, which makes an old copy useless rather than dangerous.

## 9. How a keyholder knows the page is the right one

They cannot verify it themselves, and the design does not pretend otherwise. It arranges for them not to need to:

1. **The page comes from the kit**, on media the owner prepared, not from a link. The guide says to use the stick and to disconnect from the network first.
2. **The page cannot talk to anyone.** It is one HTML file with no external resources. Its Content-Security-Policy is `default-src 'none'` with only the hashes of its own inline script and style, `connect-src 'none'`, `form-action 'none'`. It registers no service worker and stores nothing: no localStorage, no cookies, no IndexedDB. An end-to-end test fails if the page makes any request other than loading itself.
3. **A technical helper can verify it.** Releases publish SHA-256 checksums; the build is reproducible from a tagged commit with pinned dependencies (CI builds twice and compares); the guide carries the checksum of the page on the stick.
4. **A hosted copy, if the owner ever publishes one, is a convenience for obtaining the kit**, not a place to open the vault. With `localhost` credentials a hosted page cannot evaluate the keys at all, which turns this rule from advice into a property.

## 10. Rejected alternatives

- **Repair the prototype.** Its key derivation has no secret input; there is nothing to repair.
- **Secure the PHP server.** A server is one more thing that must exist on the day, and it adds nothing a file on a USB stick does not.
- **PIV with age-plugin-yubikey.** Mature, public-key (so no key needs to be present to wrap), no browser. Rejected as the primary design because: recovery would be command-line only; public-key wrapping lets anyone with the file forge a vault, and P-256 is not post-quantum, which matters for a file meant to sit for decades; and it could not be tested here without hardware. It remains the best candidate for a hardware-independent second route and could be added later as a second wrap per key without changing the format's shape. Not built.
- **Typage's WebAuthn classes as they are.** See section 4.
- **A custom format over WebCrypto (HKDF, AES-GCM, JSON).** Smaller and dependency-free, but it would be read only by Goldeneye's own code. With age, a specialist decades from now needs only the age specification.
- **Discoverable credentials (passkeys).** They occupy a slot on the key and can be enumerated by anyone with the PIN. Non-discoverable credentials leave nothing on the key that says what it is for.
- **A hosted page bound to a domain.** Section 5.
- **No PIN.** Section 6.
- **Timed release, or a server-side dead man's switch.** Needs infrastructure that outlives the owner. Out of scope by decision.

## 11. Residual risks and current platform state

**Browser support for PRF with USB/NFC security keys**, researched 2026-12-21. Sources were browser-compat-data, vendor release notes and source trees; several bug trackers could not be read directly, and those items are marked.

| Browser | State | Status for Goldeneye |
|---|---|---|
| Chrome, Edge on desktop | PRF since 116. | Expected to work. End-to-end tests run in Chromium. **Untested on hardware.** |
| Firefox on desktop | Partial from 135 (not macOS), all desktop platforms from 139. Mozilla bug 1985777 ("PRF not working on macOS") could not be confirmed either way. | Expected to work. **Untested.** |
| Safari, macOS and iOS | Security-key PRF added in 26.4 (March 2026). WebKit bug 311099 reported that 26.4 returned the wrong PRF output for USB/NFC keys; a third-party measurement in December 2026 found 26.4 on macOS still wrong and 26.6.1 on iOS correct. Whether the fix has shipped on macOS is unverified. WebKit bug 314934 (null output with a YubiKey Bio) is reportedly open. | **Do not use Safari to create a vault.** A wrong but stable output would create a vault that only that Safari version could open. Unsupported until the owner's hardware test says otherwise. |
| Chrome and Firefox on Android, NFC generally | Unconfirmed. | Unsupported. Also excluded by the `localhost` decision. |

This is the main reason routes B and C exist, and the reason the page offers "check a key": a vault created in one browser should be checked in a second browser, and with the recovery tool, before it is trusted.

**Other residual risks.**

- **Quantum computers.** Everything is symmetric: HMAC-SHA-256, HKDF, ChaCha20-Poly1305, scrypt, Shamir. There is no public-key step to break. age file keys are 128 bits, giving the commonly accepted 64-bit post-quantum margin of AES-128-class designs; the secret itself is 256 bits.
- **Hardware lifetime.** A YubiKey's storage and USB connector will not certainly survive decades in a drawer. N of at least 3, and the yearly check, are the mitigation. FIDO2 over USB may itself be retired within the vault's lifetime; the yearly check is where that would be noticed, and the remedy is to re-key onto newer keys.
- **Firmware.** hmac-secret needs YubiKey firmware 5.2 or later (per Yubico; possibly earlier). YubiKey Bio models have open PRF bug reports on Apple platforms.
- **Operating systems.** On Windows, programs other than browsers need Administrator rights to talk to a security key directly, so route B needs an elevated prompt there. On Linux, route B needs the usual udev rule for FIDO devices.
- **Dependencies.** `age-encryption` is pinned at 0.3.1 (August 2026) rather than 0.4.0, which was published the day before this was written. 0.4.0 adds parser hardening and should be adopted once it has had some weeks of use.
- **Plaintext on screen.** Once shown, the text is in the browser's memory and on the display. The page clears it on request and when closed; it cannot erase what the operating system or a screen recorder has kept.
- **Length.** The payload's size reveals roughly how long the text is.
- **The file is not hidden.** Anyone holding a copy sees that it is a Goldeneye vault, how many keys it has, and the names given to them. Names should be neutral ("Key A"), never people or places.
- **Local programs** can exercise `localhost` credentials (section 5).
- **Not yet done:** hardware tests, a completed recovery drill by a non-technical person, and an independent human review of the cryptography. Until then this is a prototype.

## 12. Evidence

| Claim | Evidence |
|---|---|
| The prototype's attack fails | A regression test replays the prototype's derivation, and variants of it, against every ciphertext in a new file. On its own that test would pass for almost any scheme; the tests with teeth are the two that follow. One presents counterfeit keys with identical public data and different hardware secrets, and they open nothing. The other lists every secret value that exists while a vault is made (the vault secret, all shares, every PRF output, stanza key and file key), searches the file and its decoded contents for each in several encodings, and checks its own search by planting each value and finding it. |
| One keyholder cannot forge | The forged file from the review is a negative vector for both readers; unit tests cover position zero, equal positions, and a keyholder altering their share to other positions. |
| The two readers agree | A fixed corpus of over four thousand altered files gets the same verdict from the page's parser and the Python tool's. |
| The tests have teeth | `tools/mutation-check.mjs` removes seventeen safety checks one at a time and requires the unit tests to fail each time. It runs in CI. |
| Any two of N open it, one does not | Unit tests for N = 2 to 5, every ordered pair, every single key; repeated in a real browser with virtual authenticators. |
| Damaged files fail safely | Tampered, truncated, wrong-version and spliced files each produce a specific, plain-language error and never a partial result. |
| The format is implementable by others | Published test vectors; the Python tool, sharing no code with the page, opens them; the stock `age` command decrypts the payload. |
| The page is inert | An end-to-end test asserts no network requests, no storage, and the CSP. |
| It works on real keys | A manual test script for the owner. **Untested until the owner reports.** |

## 13. Compared with the alternatives

The owner asked for an honest comparison. Goldeneye is the most complicated of these options and the only one that is unproven.

| | Password manager emergency access | Sealed instructions with a solicitor | Paper split between people | Goldeneye |
|---|---|---|---|---|
| Who must be trusted with the secret | The vendor's design; one nominated person | The firm and its staff | Nobody alone | Nobody alone |
| Needs two people to act together | No | No | Yes | Yes |
| Released only after death | Partly: a waiting period the owner can veto | Yes, by professional duty | No | No |
| Depends on a company existing in decades | Yes, and on the account being paid for | Yes, though firms have successors and regulators | No | No |
| Can be copied without anyone noticing | n/a | Unlikely | **Yes**: a photograph of a sheet | No: the key's secret cannot be extracted |
| Changing the secret later | Automatic | Visit or post | Re-issue every sheet | Send everyone a new file; keys stay put |
| Failure modes on the day | Account lapsed, vendor gone, feature withdrawn | Firm cannot find the envelope | Sheet lost, illegible | Key dead, PIN forgotten, no working browser or tool |
| Effort for the bereaved | Low | Low | Low | Moderate: a laptop, two keys, two PINs, a guide |
| Track record | Years, many users | Centuries | Centuries | None |

Recommendation, in order:

1. **If one trusted institution is acceptable, use a solicitor.** A sealed letter with the will is simple, is released at the right moment by someone with a professional duty, and has worked for a very long time. It is the only option here that is actually triggered by death.
2. **If the requirement really is "no single party, including a solicitor or a vendor, can read it alone", Goldeneye fits, and so does paper.** Three sheets, each carrying two of three long random parts, give two-of-three with no technology at all. Paper's weakness is silent copying; Goldeneye's is everything in section 11.
3. **Do not rely on Goldeneye alone.** Whatever is chosen, the will or a letter held with it should say that the vault exists, who holds keys, and where the guide is. And until the three outstanding items in section 11 are done, Goldeneye should hold nothing real.

A sensible combination: Goldeneye with three or four keys, one of them held by the solicitor together with its PIN and a copy of the kit. That gives the two-party property, a professional custodian, and a holder who will not open it early.

## 14. Questions for the owner

Work has proceeded on the stated defaults. Each can be changed without redesign unless noted.

| | Question | Default assumed |
|---|---|---|
| Q1 | How many keys, and how many kept as spares by the owner? | N = 3 or 4. The page accepts 2 to 8 and warns below 3. |
| Q2 | Which models and firmware? Any YubiKey Bio, Security Key series, or firmware below 5.2? | YubiKey 5 series, firmware 5.2 or later, USB-A or USB-C. |
| Q3 | What devices do keyholders own? Is a laptop or desktop available to each, or must a phone or tablet be enough? | A laptop or desktop each. If phones are essential, the vault must be bound to a hosted domain instead of `localhost`, accepting section 5's risks; the code supports it, the recommendation is against it. |
| Q4 | Which browsers do keyholders use? | Chrome, Edge or Firefox, current versions. Safari excluded until tested. |
| Q5 | Where are PINs recorded? | In writing by each keyholder, kept apart from the key. |
| Q6 | Is a solicitor or other professional available to hold one key? | Not assumed; recommended in section 13. |
| Q7 | Should a PIV wrap per key be added as a hardware-independent route? | No, not until the PRF route has been tested on hardware. |
| Q8 | Licence for the repository? | None is present. A licence file is needed before others can lawfully reuse the code; the owner must choose it. |
| Q9 | Will the repository and releases be the long-term source of the kit, or is the USB stick the only distribution? | The stick is authoritative; releases are for refreshing it. |
