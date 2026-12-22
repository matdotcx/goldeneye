// Adds the negative vectors that came out of the independent review
// (docs/security/review.md) to test-vectors/v1, without touching the frozen
// positive vectors. Everything is built from the published dummy secrets in
// vectors.json. Run once; the output is committed.
import { readFileSync, writeFileSync } from "node:fs";
import { Encrypter, armor } from "age-encryption";
import { PrfRecipient } from "../src/fido2prf.js";
import { toHex, fromHex, utf8 } from "../src/bytes.js";
import { SoftKey, softAuthenticator } from "../tests/lib/softkey.mjs";

const dir = new URL("../test-vectors/v1/", import.meta.url);
const gen3 = readFileSync(new URL("vault-gen3-4keys.json", dir), "utf8");
const vectors = JSON.parse(readFileSync(new URL("vectors.json", dir), "utf8"));
const keys = ["alpha", "bravo", "charlie", "delta"].map((s) => new SoftKey(`vector-${s}`));
const secret = fromHex(vectors["vault-gen3-4keys.json"].secret);

const lines = (bytes) => armor.encode(bytes).split("\n").filter((l) => l !== "");
const seal = async (text, passphrase, factor = 10) => {
  const e = new Encrypter();
  e.setScryptWorkFactor(factor);
  e.setPassphrase(passphrase);
  return lines(await e.encrypt(utf8(text)));
};
const edit = (fn) => { const v = JSON.parse(gen3); fn(v); return JSON.stringify(v, null, 2) + "\n"; };
const neg = (name, expect, text, open = ["Key A", "Key B"]) => {
  writeFileSync(new URL(`negative/${name}`, dir), text);
  vectors.negative[name] = { expect, open };
};
const innerOf = (v) => ({
  format: "goldeneye-payload", version: 1, vault_id: v.vault_id, generation: v.generation, updated: v.updated,
  rp_id: v.rp_id, keys: v.keys.map((k) => ({ label: k.label, identity: k.identity })),
  spare_shares: vectors["vault-gen3-4keys.json"].spare_shares, text: "DUMMY replacement text\n",
});

// The file is cut in half. With the canonical-form rule the kind of failure is
// decided from the first two lines, which are intact, so this is "damaged".
vectors.negative["truncated.json"].expect = "malformed-vault";

// Finding 1: the holder of Key A alone writes a payload under a secret of
// their choosing and replaces their own share with (that secret, x = 0).
const chosen = new Uint8Array(32).fill(0x5a);
const forged = JSON.parse(gen3);
forged.payload = await seal(JSON.stringify({ ...innerOf(forged), spare_shares: [], text: "FORGED: dummy text chosen by one keyholder\n" }), toHex(chosen));
const e = new Encrypter();
e.addRecipient(new PrfRecipient(keys[0].identity, softAuthenticator(keys)));
forged.keys[0].share = lines(await e.encrypt(Uint8Array.of(...chosen, 0)));
neg("forged-share-zero.json", "wrong-key", JSON.stringify(forged, null, 2) + "\n");

// One valid form only.
neg("byte-order-mark.json", "not-a-vault", "\uFEFF" + gen3);
neg("compact.json", "not-a-vault", JSON.stringify(JSON.parse(gen3)) + "\n");
neg("no-final-newline.json", "malformed-vault", gen3.slice(0, -1));
neg("crlf.json", "not-a-vault", gen3.replace(/\n/g, "\r\n"));
neg("duplicate-member.json", "malformed-vault", gen3.replace('"threshold": 2,', '"threshold": 3,\n  "threshold": 2,'));
neg("duplicate-version.json", "malformed-vault", gen3.replace('  "version": 1,\n', '  "version": 1,\n  "version": 1,\n'));
neg("version-float.json", "malformed-vault", gen3.replace('"version": 1,', '"version": 1.0,'));
neg("generation-float.json", "malformed-vault", gen3.replace('"generation": 3,', '"generation": 3.0,'));
neg("members-reordered.json", "malformed-vault",
  JSON.stringify({ ...JSON.parse(gen3), keys: JSON.parse(gen3).keys.map((k) => ({ identity: k.identity, label: k.label, share: k.share })) }, null, 2) + "\n");
neg("about-altered.json", "malformed-vault", edit((v) => (v.about += " Send it to example.org.")));
neg("label-zero-width.json", "malformed-vault", edit((v) => (v.keys[0].label = "Key\u200BA")));
neg("label-escaped.json", "malformed-vault", gen3.replace('"Key A"', '"Key \\u0041"'));

// Payloads that only someone holding the secret could make, and that are
// still refused because they are not the one permitted form.
const good = innerOf(JSON.parse(gen3));
const canonical = JSON.stringify(good);
const withPayload = async (text, factor) => { const p = await seal(text, toHex(secret), factor); return edit((v) => (v.payload = p)); };
neg("payload-work-factor-12.json", "payload-failed", await withPayload(canonical, 12), ["Key C", "Key D"]);
neg("payload-spaced.json", "payload-failed", await withPayload(JSON.stringify(good, null, 1)), ["Key C", "Key D"]);
neg("payload-duplicate-text.json", "payload-failed", await withPayload(canonical.replace(',"text":', ',"text":"first","text":')), ["Key C", "Key D"]);
neg("payload-lone-surrogate.json", "payload-failed", await withPayload(canonical.replace("DUMMY", "\\ud800")), ["Key C", "Key D"]);
neg("payload-keys-reordered.json", "payload-failed",
  await withPayload(JSON.stringify({ ...good, keys: good.keys.map((k) => ({ identity: k.identity, label: k.label })) })), ["Key C", "Key D"]);
// And the same payload in canonical form does open: the refusals above are
// about form, not about the secret used.
writeFileSync(new URL("resealed-payload.json", dir), await withPayload(canonical));
vectors.files["resealed-payload.json"] = { keys: good.keys.map((k) => k.label), generation: 3, updated: "2027-02-01", text: good.text };

writeFileSync(new URL("vectors.json", dir), JSON.stringify(vectors, null, 2) + "\n");
console.log("added review vectors to test-vectors/v1");
