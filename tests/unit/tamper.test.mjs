// Damaged, altered and foreign files must fail safely: a specific error, never
// a partial or different plaintext.
import { test } from "node:test";
import assert from "node:assert/strict";
import { openVault, parseVault, updateVault, serialiseVault } from "../../src/vault.js";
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
  return JSON.stringify(v, null, 2);
};

test("the untouched file opens", async () => {
  assert.equal((await open(fx.file)).payload.text, TEXT);
});

test("every error has a plain-language message", () => {
  for (const [c, m] of Object.entries(MESSAGES)) assert.ok(m.length > 20 && !/undefined|Error:/.test(m), c);
});

test("things that are not vault files", () => {
  for (const bad of ["", "hello", "{", "[]", "null", "42", '{"format":"something-else","version":1}', "-----BEGIN AGE ENCRYPTED FILE-----"]) {
    assert.throws(() => parseVault(bad), code("not-a-vault"), JSON.stringify(bad));
  }
  assert.throws(() => parseVault(undefined), code("not-a-vault"));
  assert.throws(() => parseVault(" ".repeat(2 * 1024 * 1024)), code("too-large"));
});

test("wrong versions are named as such, whatever else the file contains", () => {
  for (const version of [0, 2, 99, "1", null, 1.5]) {
    assert.throws(() => parseVault(edit((v) => (v.version = version))), code("unsupported-version"), String(version));
  }
  assert.throws(() => parseVault('{"format":"goldeneye-vault","version":2,"future":true}'), code("unsupported-version"));
  assert.throws(() => parseVault('{"format":"goldeneye-vault"}'), code("unsupported-version"));
});

test("truncation at every length is refused", () => {
  for (let n = 0; n < fx.file.length - 1; n += 7) {
    assert.throws(() => parseVault(fx.file.slice(0, n)), code("not-a-vault", "malformed-vault", "unsupported-version"), `length ${n}`);
  }
  // Trailing whitespace only is the one harmless truncation.
  assert.doesNotThrow(() => parseVault(fx.file.slice(0, -1)));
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
  const rolled = JSON.stringify({ ...JSON.parse(newer), payload: JSON.parse(fx.file).payload });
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
