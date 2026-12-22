// Generates test-vectors/v1. Run once; the output is committed and must then
// stay readable by every later version of both implementations. All keys and
// text here are dummies derived from fixed strings. Nothing is secret.
import { mkdirSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { combine } from "shamir-secret-sharing";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { base64nopad } from "@scure/base";
import { createVault, openVault, updateVault, addKey, serialiseVault, parseVault } from "../src/vault.js";
import { prfInputs, stanzaKey } from "../src/fido2prf.js";
import { decodeIdentity } from "../src/identity.js";
import { toHex } from "../src/bytes.js";
import { SoftKey, softAuthenticator } from "../tests/lib/softkey.mjs";
import { readAge } from "../tests/lib/agefile.mjs";

const dir = new URL("../test-vectors/v1/", import.meta.url);
if (existsSync(new URL("vectors.json", dir)) && !process.argv.includes("--force")) {
  console.error("test-vectors/v1 already exists. Vectors are frozen; pass --force only if the format has not been released.");
  process.exit(1);
}
mkdirSync(new URL("negative/", dir), { recursive: true });

const TEXT = "DUMMY master passphrase: correct horse battery staple\nDUMMY instructions: none of this is real. Ünïcödé too.\n";
const keys = ["alpha", "bravo", "charlie", "delta"].map((s) => new SoftKey(`vector-${s}`));
const labels = ["Key A", "Key B", "Key C", "Key D"];
const auth = softAuthenticator(keys);

const created = await createVault({
  keys: keys.slice(0, 3).map((k, i) => ({ label: labels[i], identity: k.identity })),
  text: TEXT, rpId: "localhost", today: "2026-12-21", evalPrf: auth,
});
const gen1 = serialiseVault(created.vault);
const opened = await openVault(parseVault(gen1), ["Key A", "Key B"], auth);
const updated = await updateVault(opened, { text: TEXT + "DUMMY second generation.\n", today: "2027-01-15" });
const added = await addKey(updated, { label: "Key D", identity: keys[3].identity, today: "2027-02-01", evalPrf: auth });
const gen3 = serialiseVault(added.vault);

// Step-by-step values for each key of the final file.
const steps = [];
const shares = [];
for (const [i, entry] of added.vault.keys.entries()) {
  const key = keys[i];
  const { stanzas } = readAge(entry.share);
  const nonce = base64nopad.decode(stanzas[0].args[1]);
  const inputs = prfInputs(nonce);
  const salt = (input) => createHash("sha256").update("WebAuthn PRF").update(Uint8Array.of(0)).update(input).digest();
  const outputs = { first: key.prf(inputs.first), second: key.prf(inputs.second) };
  const wrapKey = stanzaKey(outputs);
  const fileKey = chacha20poly1305(wrapKey, new Uint8Array(12)).decrypt(stanzas[0].body);
  steps.push({
    label: entry.label,
    identity: entry.identity,
    credential_id: toHex(decodeIdentity(entry.identity).credentialId),
    cred_random_with_uv: toHex(key.credRandomWithUV),
    cred_random_without_uv: toHex(key.credRandomWithoutUV),
    stanza_nonce: toHex(nonce),
    prf_input_first: toHex(inputs.first),
    prf_input_second: toHex(inputs.second),
    hmac_secret_salt_first: salt(inputs.first).toString("hex"),
    hmac_secret_salt_second: salt(inputs.second).toString("hex"),
    prf_output_first: toHex(outputs.first),
    prf_output_second: toHex(outputs.second),
    stanza_key: toHex(wrapKey),
    age_file_key: toHex(fileKey),
  });
}
// Shares in the clear, recovered by opening with each key.
import { Decrypter, armor } from "age-encryption";
import { PrfIdentity } from "../src/fido2prf.js";
for (const [i, entry] of added.vault.keys.entries()) {
  const d = new Decrypter();
  d.addIdentity(new PrfIdentity(entry.identity, auth));
  const share = await d.decrypt(armor.decode(entry.share.join("\n") + "\n"));
  steps[i].share = toHex(share);
  shares.push(share);
}
const secret = await combine([shares[0], shares[2]]);

const vectors = {
  description: "Goldeneye vault format v1 test vectors. All keys are software models with published secrets; nothing here is secret. See docs/FORMAT.md.",
  prf_model: "output = HMAC-SHA-256(cred_random_with_uv, SHA-256('WebAuthn PRF' || 0x00 || input))",
  files: {
    "vault-gen1-3keys.json": { keys: labels.slice(0, 3), generation: 1, updated: "2026-12-21", text: TEXT },
    "vault-gen3-4keys.json": { keys: labels, generation: 3, updated: "2027-02-01", text: TEXT + "DUMMY second generation.\n" },
  },
  "vault-gen3-4keys.json": {
    keys: steps,
    secret: toHex(secret),
    payload_passphrase: toHex(secret),
    spare_shares: added.payload.spare_shares,
  },
  negative: {},
};

writeFileSync(new URL("vault-gen1-3keys.json", dir), gen1);
writeFileSync(new URL("vault-gen3-4keys.json", dir), gen3);

const neg = (name, expect, text, open = ["Key A", "Key B"]) => {
  writeFileSync(new URL(`negative/${name}`, dir), text);
  vectors.negative[name] = { expect, open };
};
const edit = (fn) => { const v = JSON.parse(gen3); fn(v); return JSON.stringify(v, null, 2) + "\n"; };
const flip = (s, at) => s.slice(0, at) + (s[at] === "A" ? "B" : "A") + s.slice(at + 1);
neg("not-json.json", "not-a-vault", "this is not a vault\n");
neg("truncated.json", "not-a-vault", gen3.slice(0, Math.floor(gen3.length / 2)));
neg("version-2.json", "unsupported-version", edit((v) => (v.version = 2)));
neg("extra-field.json", "malformed-vault", edit((v) => (v.comment = "hello")));
neg("threshold-1.json", "malformed-vault", edit((v) => (v.threshold = 1)));
neg("tampered-payload.json", "payload-failed", edit((v) => (v.payload[4] = flip(v.payload[4], 10))));
neg("tampered-share.json", "wrong-key", edit((v) => (v.keys[0].share[2] = flip(v.keys[0].share[2], 5))));
neg("swapped-shares.json", "wrong-key", edit((v) => ([v.keys[0].share, v.keys[1].share] = [v.keys[1].share, v.keys[0].share])));
// A payload from an unrelated vault.
const foreign = await createVault({
  keys: keys.slice(0, 2).map((k, i) => ({ label: labels[i], identity: k.identity })),
  text: "DUMMY foreign vault", rpId: "localhost", today: "2026-12-21", evalPrf: auth,
});
neg("spliced-payload.json", "payload-failed", edit((v) => (v.payload = foreign.vault.payload)), ["Key C", "Key D"]);
// Rollback of the payload alone: same secret, so it opens, and says so.
writeFileSync(new URL("rollback-payload.json", dir), edit((v) => (v.payload = JSON.parse(gen1).payload)));
vectors.files["rollback-payload.json"] = { keys: labels.slice(0, 3), generation: 1, updated: "2026-12-21", text: TEXT, warnings: ["header-version-altered", "header-keys-altered"] };
neg("wrong-vault-id.json", "payload-mismatch", edit((v) => (v.vault_id = "0".repeat(32))));

writeFileSync(new URL("vectors.json", dir), JSON.stringify(vectors, null, 2) + "\n");
console.log("wrote test-vectors/v1");
