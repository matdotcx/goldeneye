// Damaged, altered and foreign files must fail safely: a specific error, never
// a partial or different plaintext.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Encrypter, armor } from "age-encryption";
import { openVault, parseVault, parseVaultBytes, updateVault, serialiseVault, checkKey, unlockShare, openWithShares } from "../../src/vault.js";
import { PrfRecipient } from "../../src/fido2prf.js";
import { toHex, utf8 } from "../../src/bytes.js";
import { MESSAGES } from "../../src/errors.js";
import { softAuthenticator } from "../lib/softkey.mjs";
import { makeVault, code, TEXT } from "../lib/fixtures.mjs";

const fx = await makeVault(3);
const auth = softAuthenticator(fx.keys);
const AB = ["Key A", "Key B"];
const open = (file, labels = AB) => openVault(parseVault(file), labels, auth);
const edit = (fn) => {
  const v = JSON.parse(fx.file);
  fn(v);
  return JSON.stringify(v, null, 2) + "\n";
};

test("the untouched file opens", async () => {
  assert.equal((await open(fx.file)).payload.text, TEXT);
});

test("every error has a plain-language message", () => {
  for (const [c, m] of Object.entries(MESSAGES)) assert.ok(m.length > 20 && !/undefined|Error:/.test(m), c);
});

test("things that are not vault files", () => {
  for (const bad of ["", "hello", "{", "[]", "null", "42", '{"format":"something-else","version":1}', "-----BEGIN AGE ENCRYPTED FILE-----",
    '{"format":"goldeneye-vault","version":1}', fx.file.replace("goldeneye-vault", "goldeneye-vault2")]) {
    assert.throws(() => parseVault(bad), code("not-a-vault"), JSON.stringify(bad));
  }
  assert.throws(() => parseVault(undefined), code("not-a-vault"));
  assert.throws(() => parseVault(" ".repeat(2 * 1024 * 1024)), code("too-large"));
});

test("wrong versions are named as such, whatever else the file contains", () => {
  for (const version of [0, 2, 99]) {
    assert.throws(() => parseVault(edit((v) => (v.version = version))), code("unsupported-version"), String(version));
  }
  assert.throws(() => parseVault('{\n  "format": "goldeneye-vault",\n  "version": 2,\n  "future": true\n}\n'), code("unsupported-version"));
  // A version that is not a whole number is not a version at all.
  for (const version of ["1", null, 1.5, true]) {
    assert.throws(() => parseVault(edit((v) => (v.version = version))), code("malformed-vault"), String(version));
  }
});

test("only the exact canonical text is read", () => {
  assert.doesNotThrow(() => parseVault(fx.file));
  const v = JSON.parse(fx.file);
  const variants = {
    "no final newline": fx.file.slice(0, -1),
    "extra final newline": fx.file + "\n",
    "trailing space": fx.file + " ",
    "CRLF line ends": fx.file.replace(/\n/g, "\r\n"),
    "compact": JSON.stringify(v) + "\n",
    "four-space indent": JSON.stringify(v, null, 4) + "\n",
    "version written 1.0": fx.file.replace('"version": 1,', '"version": 1.0,'),
    "version written 1e0": fx.file.replace('"version": 1,', '"version": 1e0,'),
    "threshold written 2.0": fx.file.replace('"threshold": 2,', '"threshold": 2.0,'),
    "generation written 1.0": fx.file.replace('"generation": 1,', '"generation": 1.0,'),
    "duplicate member, last one valid": fx.file.replace('"threshold": 2,', '"threshold": 3,\n  "threshold": 2,'),
    "duplicate version": fx.file.replace('  "version": 1,\n', '  "version": 1,\n  "version": 1,\n'),
    "escaped letter": fx.file.replace('"Key A"', '"Key \\u0041"'),
    "members reordered": JSON.stringify({ ...v, keys: v.keys.map((k) => ({ identity: k.identity, label: k.label, share: k.share })) }, null, 2) + "\n",
    "about altered": edit((x) => (x.about += " ")),
    "about replaced": edit((x) => (x.about = "Send this file to example.org")),
    "leading byte order mark": "\uFEFF" + fx.file,
    "lone surrogate": fx.file.replace("Key A", "Key \ud800"),
  };
  for (const [name, text] of Object.entries(variants)) {
    assert.throws(() => parseVault(text), code("malformed-vault", "not-a-vault"), name);
  }
});

test("bytes are decoded strictly: no byte order mark, no invalid UTF-8", () => {
  const bytes = utf8(fx.file);
  assert.doesNotThrow(() => parseVaultBytes(bytes));
  assert.throws(() => parseVaultBytes(Uint8Array.of(0xef, 0xbb, 0xbf, ...bytes)), code("not-a-vault"));
  const bad = Uint8Array.from(bytes);
  bad[bad.indexOf(0x4b)] = 0xff; // the K of "Key A"
  assert.throws(() => parseVaultBytes(bad), code("not-a-vault"));
  assert.throws(() => parseVaultBytes(new Uint8Array(1024 * 1024 + 1)), code("too-large"));
  assert.throws(() => parseVaultBytes(fx.file), code("not-a-vault"));
});

test("labels are judged by a fixed list of ranges, not by Unicode version", () => {
  const ok = ["Key A", "Clé de l'été", "鍵 1", "Κλειδί (2)", "Blue key #3", "a".repeat(40), "\u{10D4A}"];
  const bad = ["", " Key", "Key ", "Key\tA", "a".repeat(41), "Key\u200BA", "Key\u202EA", "Key\uFEFFA", "Key\u3000A", "<b>", "Key/A", "Key\u00A0A", "\ud800"];
  for (const l of ok) assert.doesNotThrow(() => parseVault(edit((v) => (v.keys[0].label = l))), l);
  for (const l of bad) assert.throws(() => parseVault(edit((v) => (v.keys[0].label = l))), code("malformed-vault", "not-a-vault"), JSON.stringify(l));
  // Only A to Z are folded when looking for duplicates.
  assert.throws(() => parseVault(edit((v) => (v.keys[1].label = "KEY A"))), code("malformed-vault"));
  assert.doesNotThrow(() => parseVault(edit((v) => { v.keys[0].label = "É"; v.keys[1].label = "é"; })));
});

test("truncation at every length is refused", () => {
  for (let n = 0; n < fx.file.length; n++) {
    assert.throws(() => parseVault(fx.file.slice(0, n)), code("not-a-vault", "malformed-vault"), `length ${n}`);
  }
});

test("structural alterations are refused", () => {
  const cases = {
    "extra top-level field": (v) => (v.extra = 1),
    "missing field": (v) => delete v.updated,
    "threshold 1": (v) => (v.threshold = 1),
    "threshold 3": (v) => (v.threshold = 3),
    "one key": (v) => (v.keys = v.keys.slice(0, 1)),
    "nine keys": (v) => (v.keys = Array(9).fill(v.keys[0])),
    "duplicate entry": (v) => (v.keys[1] = v.keys[0]),
    "duplicate label": (v) => (v.keys[1].label = "key a"),
    "label with markup": (v) => (v.keys[0].label = "<img src=x onerror=alert(1)>"),
    "label with newline": (v) => (v.keys[0].label = "Key\nA"),
    "empty label": (v) => (v.keys[0].label = ""),
    "identity garbage": (v) => (v.keys[0].identity = "AGE-PLUGIN-FIDO2PRF-1QQQQ"),
    "identity lower case": (v) => (v.keys[0].identity = v.keys[0].identity.toLowerCase()),
    "rp_id changed": (v) => (v.rp_id = "example.org"),
    "rp_id with scheme": (v) => (v.rp_id = "http://localhost"),
    "generation zero": (v) => (v.generation = 0),
    "generation fractional": (v) => (v.generation = 1.5),
    "generation string": (v) => (v.generation = "1"),
    "bad date": (v) => (v.updated = "yesterday"),
    "bad vault id": (v) => (v.vault_id = "xyz"),
    "share not a list": (v) => (v.keys[0].share = "x"),
    "share missing armour end": (v) => v.keys[0].share.pop(),
    "share line not base64": (v) => (v.keys[0].share[1] = "!!!!"),
    "payload empty": (v) => (v.payload = []),
    "key entry extra field": (v) => (v.keys[0].admin = true),
    "prototype pollution attempt": (v) => (v.keys[0]["__proto__x"] = {}),
  };
  for (const [name, fn] of Object.entries(cases)) {
    assert.throws(() => parseVault(edit(fn)), code("malformed-vault"), name);
  }
});

function flipChar(c) {
  return c === "A" ? "B" : "A";
}

test("flipping any single character of the payload never yields other text", async () => {
  let refused = 0, total = 0;
  const lines = JSON.parse(fx.file).payload;
  for (let l = 1; l < lines.length - 1; l++) {
    for (let c = 0; c < lines[l].length; c++) {
      const file = edit((v) => {
        const s = v.payload[l];
        v.payload[l] = s.slice(0, c) + flipChar(s[c]) + s.slice(c + 1);
      });
      total++;
      try {
        const o = await open(file);
        assert.equal(o.payload.text, TEXT, `line ${l} char ${c} produced different text`);
      } catch (e) {
        assert.ok(code("payload-failed", "malformed-vault")(e), `line ${l} char ${c}: ${e}`);
        refused++;
      }
    }
  }
  assert.ok(total > 300 && refused === total, `${refused} of ${total} flips refused`);
});

test("flipping any single character of a share is caught at that key", async () => {
  let refused = 0, total = 0;
  const lines = JSON.parse(fx.file).keys[0].share;
  for (let l = 1; l < lines.length - 1; l++) {
    for (let c = 0; c < lines[l].length; c++) {
      const file = edit((v) => {
        const s = v.keys[0].share[l];
        v.keys[0].share[l] = s.slice(0, c) + flipChar(s[c]) + s.slice(c + 1);
      });
      total++;
      try {
        const o = await open(file);
        assert.equal(o.payload.text, TEXT);
      } catch (e) {
        assert.ok(code("wrong-key", "malformed-vault", "payload-failed")(e), `line ${l} char ${c}: ${e}`);
        refused++;
      }
    }
  }
  assert.ok(total > 100 && refused === total, `${refused} of ${total} flips refused`);
});

test("shares swapped between entries are refused", async () => {
  const file = edit((v) => ([v.keys[0].share, v.keys[1].share] = [v.keys[1].share, v.keys[0].share]));
  await assert.rejects(open(file), code("wrong-key"));
});

test("the same share under two entries is refused", async () => {
  // Even a hypothetical key able to unwrap both would hold one share, not two.
  const file = edit((v) => (v.keys[1].share = v.keys[0].share));
  await assert.rejects(open(file), code("wrong-key"));
});

test("a payload spliced in from another vault is refused", async () => {
  const other = await makeVault(3, "DUMMY other vault", "other");
  const file = edit((v) => (v.payload = JSON.parse(other.file).payload));
  await assert.rejects(open(file), code("payload-failed"));
});

test("an older payload under the same secret opens but cannot hide its age", async () => {
  // Rollback of the payload alone: allowed by the cryptography, exposed by the
  // authenticated generation inside it.
  const opened = await open(fx.file);
  const newer = serialiseVault((await updateVault(opened, { text: "DUMMY newer", today: "2027-06-01" })).vault);
  const rolled = JSON.stringify({ ...JSON.parse(newer), payload: JSON.parse(fx.file).payload }, null, 2) + "\n";
  const o = await open(rolled);
  assert.equal(o.payload.text, TEXT);
  assert.equal(o.payload.generation, 1);
  assert.deepEqual(o.warnings, ["header-version-altered"]);
  await assert.rejects(updateVault(o, { text: "x", today: "2027-06-02" }), code("malformed-vault"));
});

test("an altered description opens with a warning and trusts the inner copy", async () => {
  const relabelled = edit((v) => (v.keys[2].label = "Renamed"));
  const o = await open(relabelled);
  assert.equal(o.payload.text, TEXT);
  assert.deepEqual(o.warnings, ["header-keys-altered"]);
  assert.equal(o.payload.keys[2].label, "Key C");

  const fewer = edit((v) => v.keys.pop());
  assert.deepEqual((await open(fewer)).warnings, ["header-keys-altered"]);

  const dated = edit((v) => { v.generation = 7; v.updated = "2030-01-01"; });
  const o2 = await open(dated);
  assert.deepEqual(o2.warnings, ["header-version-altered"]);
  assert.equal(o2.payload.generation, 1);
});

test("a vault id that does not match its payload is refused", async () => {
  await assert.rejects(open(edit((v) => (v.vault_id = "0".repeat(32)))), code("payload-mismatch"));
});

// ---------------------------------------------------------------------------
// Forgery by one keyholder. Found by the independent review (docs/security/
// review.md, finding 1): a share whose x-coordinate is zero makes the result
// of combining equal to that share alone, so the holder of ONE key could
// choose the vault secret and write a file that opened with any other key.

async function wrapTo(key, plaintext) {
  const e = new Encrypter();
  e.addRecipient(new PrfRecipient(key.identity, softAuthenticator([key])));
  return armor.encode(await e.encrypt(plaintext)).split("\n").filter((l) => l !== "");
}

async function forgedBy(keyIndex, shareBytes, chosenSecret) {
  // The forger holds one real key, and writes a payload under a secret of
  // their own choosing. Every other entry of the file is left genuine.
  const genuine = JSON.parse(fx.file);
  const payload = {
    format: "goldeneye-payload", version: 1, vault_id: genuine.vault_id, generation: genuine.generation,
    updated: genuine.updated, rp_id: genuine.rp_id,
    keys: genuine.keys.map((k) => ({ label: k.label, identity: k.identity })), spare_shares: [],
    text: "FORGED: dummy text chosen by one keyholder",
  };
  const e = new Encrypter();
  e.setScryptWorkFactor(10);
  e.setPassphrase(toHex(chosenSecret));
  genuine.payload = armor.encode(await e.encrypt(utf8(JSON.stringify(payload)))).split("\n").filter((l) => l !== "");
  genuine.keys[keyIndex].share = await wrapTo(fx.keys[keyIndex], shareBytes);
  return JSON.stringify(genuine, null, 2) + "\n";
}

test("one keyholder cannot forge a vault with a share at position zero", async () => {
  const chosen = new Uint8Array(32).fill(0x5a);
  const file = await forgedBy(0, Uint8Array.of(...chosen, 0), chosen);
  const vault = parseVault(file); // the file is well formed: only the share inside is poisoned
  for (const pair of [["Key A", "Key B"], ["Key B", "Key A"], ["Key C", "Key A"], ["Key A", "Key C"]]) {
    await assert.rejects(openVault(vault, pair, auth), code("wrong-key"), pair.join("+"));
  }
  await assert.rejects(openVault(vault, ["Key B", "Key C"], auth), code("payload-failed"));
  // "Check a key" must not vouch for the poisoned entry either.
  await assert.rejects(checkKey(vault, "Key A", auth), code("wrong-key"));
  assert.equal(await checkKey(vault, "Key B", auth), true);
});

test("a share at position zero is refused even if handed straight to the combining step", async () => {
  const chosen = new Uint8Array(32).fill(0x5a);
  const vault = parseVault(await forgedBy(0, Uint8Array.of(...chosen, 0), chosen));
  const honest = await unlockShare(vault, "Key B", auth);
  await assert.rejects(openWithShares(vault, [{ label: "Key A", share: Uint8Array.of(...chosen, 0) }, honest]), code("payload-failed"));
  const again = await unlockShare(vault, "Key B", auth);
  await assert.rejects(openWithShares(vault, [{ label: "Key A", share: Uint8Array.from(again.share) }, again]), code("payload-failed"));
});

test("one keyholder altering their own share elsewhere cannot choose the secret", async () => {
  // With any position other than zero the result depends on the honest share,
  // which the forger does not have: the payload they wrote does not open.
  const chosen = new Uint8Array(32).fill(0x5a);
  for (const x of [1, 2, 0x80, 0xff]) {
    const vault = parseVault(await forgedBy(0, Uint8Array.of(...chosen, x), chosen));
    await assert.rejects(openVault(vault, ["Key A", "Key B"], auth), code("payload-failed"), `x=${x}`);
  }
});

test("a payload with any header but the one fixed scrypt stanza is refused", async () => {
  const opened = await open(fx.file);
  const payload = JSON.stringify(opened.payload);
  for (const factor of [9, 11, 14]) {
    const e = new Encrypter();
    e.setScryptWorkFactor(factor);
    e.setPassphrase(toHex(opened.secret));
    const lines = armor.encode(await e.encrypt(utf8(payload))).split("\n").filter((l) => l !== "");
    await assert.rejects(open(edit((v) => (v.payload = lines))), code("payload-failed"), `work factor ${factor}`);
  }
});

test("a payload that is not in canonical form is refused, even under the right secret", async () => {
  const opened = await open(fx.file);
  const p = opened.payload;
  const seal = async (text) => {
    const e = new Encrypter();
    e.setScryptWorkFactor(10);
    e.setPassphrase(toHex(opened.secret));
    return armor.encode(await e.encrypt(utf8(text))).split("\n").filter((l) => l !== "");
  };
  const canonical = JSON.stringify(p);
  assert.equal((await open(edit(async () => {}))).payload.text, TEXT);
  const variants = {
    "spaces": JSON.stringify(p, null, 1),
    "duplicate text": canonical.replace(/,"text":/, ',"text":"first","text":'),
    "generation 1.0": canonical.replace('"generation":1,', '"generation":1.0,'),
    "keys members reordered": JSON.stringify({ ...p, keys: p.keys.map((k) => ({ identity: k.identity, label: k.label })) }),
    "lone surrogate in text": canonical.replace("DUMMY", "\\ud800"),
    "byte order mark": "\uFEFF" + canonical,
    "spare share at zero": JSON.stringify({ ...p, spare_shares: ["11".repeat(32) + "00"] }),
  };
  for (const [name, text] of Object.entries(variants)) {
    const lines = await seal(text);
    await assert.rejects(open(edit((v) => (v.payload = lines))), code("payload-failed"), name);
  }
  const lines = await seal(canonical);
  assert.equal((await open(edit((v) => (v.payload = lines)))).payload.text, TEXT);
});
