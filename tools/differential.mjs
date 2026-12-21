// Prints a corpus of altered vault files with the verdict of the page's
// parser on each, one JSON object per line: {"input": base64, "verdict": code}.
// recovery/tests/test_differential.py feeds the same bytes to the recovery
// tool's parser and requires the same verdict on every one. The corpus is
// deterministic (a fixed seed), so a disagreement can be reproduced.
import { readFileSync } from "node:fs";
import { parseVaultBytes } from "../src/vault.js";

const base = readFileSync(new URL("../test-vectors/v1/vault-gen3-4keys.json", import.meta.url));
const text = base.toString("utf8");

let seed = 0x9e3779b9;
const rnd = (n) => {
  // xorshift32
  seed ^= seed << 13; seed >>>= 0;
  seed ^= seed >>> 17;
  seed ^= seed << 5; seed >>>= 0;
  return seed % n;
};
const pick = (a) => a[rnd(a.length)];

const cases = [base];
const addText = (t) => cases.push(Buffer.from(t, "utf8"));
const addBytes = (b) => cases.push(Buffer.from(b));

// Hand-written cases: the differences the independent review found, and kin.
const v = () => JSON.parse(text);
const pretty = (o, indent = 2) => JSON.stringify(o, null, indent) + "\n";
const edits = [
  (o) => (o.version = 1.5), (o) => (o.version = true), (o) => (o.version = "1"), (o) => (o.version = 2), (o) => (o.version = 0),
  (o) => (o.version = 1e21), (o) => (o.version = -1), (o) => (o.version = null), (o) => (o.version = [1]),
  (o) => (o.threshold = 1), (o) => (o.threshold = true), (o) => (o.generation = 2 ** 53), (o) => (o.generation = 2 ** 53 - 1),
  (o) => (o.generation = 0), (o) => (o.generation = -1), (o) => (o.generation = true), (o) => (o.generation = 1e300),
  (o) => (o.about = ""), (o) => (o.about += "x"), (o) => (o.about = null), (o) => (o.about = "\u{1F600}".repeat(1500)),
  (o) => (o.updated = "2027-02-1"), (o) => (o.updated = "٢٠٢٧-٠٢-٠١"), (o) => (o.updated = 20270201),
  (o) => (o.rp_id = "LOCALHOST"), (o) => (o.rp_id = ""), (o) => (o.rp_id = "localhost."), (o) => (o.rp_id = "a".repeat(254)),
  (o) => (o.vault_id = o.vault_id.toUpperCase()), (o) => (o.vault_id = o.vault_id + "0"),
  (o) => (o.keys = []), (o) => (o.keys = o.keys.slice(0, 1)), (o) => (o.keys = {}), (o) => (o.keys = null),
  (o) => (o.keys = [...o.keys, ...o.keys]), (o) => (o.keys[1] = o.keys[0]), (o) => (o.keys[1].identity = o.keys[0].identity),
  (o) => (o.keys[0].identity = o.keys[0].identity.toLowerCase()), (o) => (o.keys[0].identity += "Q"),
  (o) => (o.keys[0].identity = "AGE-PLUGIN-FIDO2PRF-1"), (o) => (o.keys[0].identity = 7),
  (o) => (o.keys[0].share = []), (o) => (o.keys[0].share = o.keys[0].share.slice(0, 2)), (o) => (o.keys[0].share[1] += "="),
  (o) => (o.keys[0].share[1] = ""), (o) => (o.keys[0].share[1] = "A".repeat(65)), (o) => (o.keys[0].share[1] = "A-_A"),
  (o) => (o.keys[0].share = Array(2049).fill("AAAA")), (o) => o.keys[0].share.push("x"), (o) => (o.keys[0].share[0] += " "),
  (o) => (o.payload = o.keys[0].share), (o) => (o.payload = "x"), (o) => (o.payload = [1, 2, 3]),
  (o) => (o.extra = 1), (o) => delete o.about, (o) => (o.keys[0].extra = 1), (o) => delete o.keys[0].share,
  (o) => (o["__proto__x"] = 1), (o) => (o.keys[0].constructor = 1),
];
for (const e of edits) { const o = v(); e(o); addText(pretty(o)); }

const labels = [
  "Key A", "key a", "KEY B", "Key  A", " Key", "Key ", "", "a".repeat(40), "a".repeat(41), "\u{1F600}", "\u{10000}".repeat(40),
  "\u{10000}".repeat(41), "\u{10D4A}", "\u{3FFFF}", "\u{40000}", "É", "é", "ÉCOLE", "école", "ß", "SS", "İ", "i\u0307", "ǅ", "K",
  "Key\u0000A", "Key\tA", "Key\nA", "Key\u007FA", "Key\u0080A", "Key\u00A0A", "Key\u00ADA", "Key\u00BFA", "Key\u00C0A", "Key\u00D7A",
  "Key\u0301", "Key\u061CA", "Key\u1FFFA", "Key\u2000A", "Key\u200BA", "Key\u2028A", "Key\u202EA", "Key\u2BFFA", "Key\u2C00A",
  "Key\u2FFFA", "Key\u3000A", "Key\u3001A", "鍵", "キー", "Key\uD7FFA", "Key\uE000A", "Key\uF8FFA", "Key\uF900A", "Key\uFDCFA",
  "Key\uFDD0A", "Key\uFDF0A", "Key\uFDFFA", "Key\uFE00A", "Key\uFEFFA", "Key\uFFFDA", "Key\uFFFFA", "<b>", "Key/A", "Key\\A",
  'Key"A', "Key+A", "Key,A", "Key:A", "Key;A", "Key@A", "Key[A]", "Key_A", "Key-A", "Key.A", "Key'A", "Key(A)", "Key#A", "Key*A",
  "ａ", "Ａ", "𝐀", "\u0041\u030A", "\u00C5", "\u212B",
];
for (const l of labels) {
  for (const at of [0, 1]) { const o = v(); o.keys[at].label = l; addText(pretty(o)); }
}

const raw = [
  "", " ", "\n", "{", "{}", "[]", "null", "1", '"goldeneye-vault"', text.slice(0, 40), text.slice(0, 60), text.slice(0, 500),
  text.slice(0, -1), text.slice(0, -2), text + "\n", text + " ", " " + text, "\n" + text, text + "{}", text + text, "\uFEFF" + text,
  text.replace(/\n/g, "\r\n"), text.replace(/\n/g, "\r"), text.replace(/ {2}/g, "\t"), JSON.stringify(v()), JSON.stringify(v()) + "\n",
  pretty(v(), 4), pretty(v(), 1), pretty(v(), "\t"),
  text.replace('"version": 1,', '"version": 1.0,'), text.replace('"version": 1,', '"version": 1e0,'),
  text.replace('"version": 1,', '"version": 01,'), text.replace('"version": 1,', '"version": +1,'),
  text.replace('"version": 1,', '"version": 1 ,'), text.replace('"version": 1,', '"version":1,'),
  text.replace('"version": 1,', '"version": 2,'), text.replace('"version": 1,', '"version": 10,'),
  text.replace('"version": 1,', '"version": 1234567890,'), text.replace('"version": 1,', '"version": 123456789,'),
  text.replace('"version": 1,', '"version": 00,'), text.replace('"version": 1,', '"version": -0,'),
  text.replace('"version": 1,', '"version": 2,\n  "version": 1,'), text.replace('"version": 1,', '"version": 1,\n  "version": 2,'),
  text.replace('"version": 1,', '"version": NaN,'), text.replace('"version": 1,', '"version": Infinity,'),
  text.replace('"version": 1,', '"version": 1, "x": 1,'), text.replace('"version": 1,\n', ""),
  text.replace('"format": "goldeneye-vault"', '"format": "goldeneye-vault", "format": "goldeneye-vault"'),
  text.replace('"format": "goldeneye-vault"', '"format": "goldeneye-vault "'),
  text.replace('"format": "goldeneye-vault"', '"format": "goldeneye-\\u0076ault"'),
  text.replace('"format"', '"\\u0066ormat"'), text.replace("{\n", "{\n\n"), text.replace("{\n", "{ \n"),
  text.replace('"threshold": 2,', '"threshold": 2.0,'), text.replace('"threshold": 2,', '"threshold": 2e0,'),
  text.replace('"threshold": 2,', '"threshold": 3,\n  "threshold": 2,'), text.replace('"threshold": 2,', '"threshold": 2,\n  "threshold": 2,'),
  text.replace('"generation": 3,', '"generation": 3.0,'), text.replace('"generation": 3,', '"generation": 03,'),
  text.replace('"generation": 3,', '"generation": 9007199254740993,'), text.replace('"generation": 3,', '"generation": 1e2,'),
  text.replace('"generation": 3,', '"generation": 100000000000000000000000000000000000000000,'),
  text.replace('"Key A"', '"Key \\u0041"'), text.replace('"Key A"', '"Key\\/A"'), text.replace('"Key A"', '"Key \\ud800"'),
  text.replace('"Key A"', '"Key \\ud83d\\ude00"'), text.replace("Key A", "Key \ud800"), text.replace('"Key A"', "'Key A'"),
  text.replace('"keys": [', '"keys": [ '), text.replace(/,\n {2}"payload"/, ',\n  "payload" '), text.replace(/\]\n\}\n$/, "],\n}\n"),
  text.replace(/\]\n\}\n$/, "]\n}\n// comment\n"), text.replace("{\n", "{\n  /* c */\n"),
  "[".repeat(100000), "{\n  \"format\": \"goldeneye-vault\",\n  \"version\": 1,\n" + "[".repeat(100000),
  text.replace('"payload": [', '"payload": ' + "[".repeat(5000) + "]".repeat(5000) + ",\n  \"x\": ["),
];
for (const r of raw) addText(r);

// Byte-level cases.
addBytes(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), base]));
addBytes(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]));
addBytes(Buffer.from(text, "utf16le"));
addBytes(Buffer.from(text, "latin1"));
addBytes(Buffer.concat([base, Buffer.from([0])]));
addBytes(Buffer.concat([base, Buffer.from([0x1a])]));
for (const bad of [[0xff], [0xc0, 0x80], [0xed, 0xa0, 0x80], [0xf4, 0x90, 0x80, 0x80], [0xe2, 0x82], [0x80]]) {
  const at = base.indexOf("Key A") + 4;
  addBytes(Buffer.concat([base.subarray(0, at), Buffer.from(bad), base.subarray(at + 1)]));
  const about = base.indexOf("This is a Goldeneye") + 5;
  addBytes(Buffer.concat([base.subarray(0, about), Buffer.from(bad), base.subarray(about)]));
}
addBytes(Buffer.alloc(1024 * 1024 + 1, 0x20));
addBytes(Buffer.concat([base, Buffer.alloc(1024 * 1024 - base.length, 0x20)]));
addBytes(Buffer.concat([base, Buffer.alloc(1024 * 1024 - base.length + 1, 0x20)]));

// Random alterations.
const interesting = ["\"", "\\", "\n", "\r\n", " ", ",", ":", "{", "}", "[", "]", "0", "1.0", "-", "e5", "null", "true", "\\u0041", "\uFEFF", "é", "\u{1F600}", "\u0000", "/*", "=", "A"];
for (let i = 0; i < 2500; i++) {
  let b = Buffer.from(base);
  const n = 1 + rnd(3);
  for (let j = 0; j < n; j++) {
    const at = rnd(b.length);
    switch (rnd(6)) {
      case 0: b[at] ^= 1 << rnd(8); break;
      case 1: b = Buffer.concat([b.subarray(0, at), b.subarray(at + 1 + rnd(4))]); break;
      case 2: b = Buffer.concat([b.subarray(0, at), Buffer.from(pick(interesting), "utf8"), b.subarray(at)]); break;
      case 3: { const len = 1 + rnd(80); b = Buffer.concat([b.subarray(0, at), b.subarray(at, at + len), b.subarray(at)]); break; }
      case 4: b = b.subarray(0, at); break;
      case 5: { const lines = b.toString("latin1").split("\n"); const k = rnd(lines.length); lines.splice(rnd(lines.length), 0, lines[k]); b = Buffer.from(lines.join("\n"), "latin1"); break; }
    }
    if (b.length === 0) break;
  }
  addBytes(b);
}
// Random alterations of the first lines, where the kind of failure is decided.
for (let i = 0; i < 1500; i++) {
  const b = Buffer.from(base);
  const at = rnd(120);
  if (rnd(2)) b[at] ^= 1 << rnd(8);
  else b[at] = pick(interesting).charCodeAt(0) & 0xff;
  addBytes(b);
}

for (const input of cases) {
  let verdict = "ok";
  try {
    parseVaultBytes(new Uint8Array(input));
  } catch (e) {
    verdict = e.name === "GoldeneyeError" ? e.code : `crash: ${e.name}`;
  }
  process.stdout.write(JSON.stringify({ input: input.toString("base64"), verdict }) + "\n");
}
