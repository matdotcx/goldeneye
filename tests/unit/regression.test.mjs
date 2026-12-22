// Regression: the prototype derived its key as
//     SHA-256(credentialID1 + credentialID2 + salt)
// from values that were all stored beside the ciphertext, so a copy of the
// stored data was enough to decrypt it. These tests take ALL stored data of a
// new vault, and no keys, and show that this attack and its obvious variants
// recover nothing; then show structurally that the public data cannot be
// enough, because a key presenting identical public data but lacking the
// hardware secret fails.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createDecipheriv, webcrypto } from "node:crypto";
import { Decrypter, armor } from "age-encryption";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { openVault, checkKey, parseVault, unlockShare } from "../../src/vault.js";
import { base64nopad } from "@scure/base";
import { prfInputs, stanzaKey } from "../../src/fido2prf.js";
import { softAuthenticator } from "../lib/softkey.mjs";
import { decodeIdentity } from "../../src/identity.js";
import { LABEL } from "../../src/fido2prf.js";
import { toHex, utf8 } from "../../src/bytes.js";
import { SoftKey } from "../lib/softkey.mjs";
import { readAge } from "../lib/agefile.mjs";
import { makeVault, code } from "../lib/fixtures.mjs";

const { file, keys } = await makeVault(3);
// From here on the "attacker" uses only `file`.
const stored = JSON.parse(file);

function everyPublicString() {
  // Every value stored anywhere in the file, in the encodings an attacker would try.
  const out = new Set(["", stored.vault_id, stored.rp_id, stored.updated, String(stored.generation), stored.about]);
  const ages = [stored.payload, ...stored.keys.map((k) => k.share)].map(readAge);
  for (const a of ages) {
    for (const s of a.stanzas) {
      for (const arg of s.args) out.add(arg);
      out.add(Buffer.from(s.body).toString("base64"));
      out.add(toHex(s.body));
    }
  }
  for (const k of stored.keys) {
    out.add(k.label);
    out.add(k.identity);
  }
  return { strings: [...out], ages };
}

function credentialEncodings() {
  return stored.keys.map((k) => {
    const id = Buffer.from(decodeIdentity(k.identity).credentialId);
    return [id.toString("base64"), id.toString("base64url"), id.toString("hex"), k.identity];
  });
}

function candidateKeys() {
  const { strings } = everyPublicString();
  const creds = credentialEncodings();
  const keysOut = [];
  const h = (s) => createHash("sha256").update(s).digest();
  for (let i = 0; i < creds.length; i++) {
    for (let j = 0; j < creds.length; j++) {
      if (i === j) continue;
      for (let enc = 0; enc < creds[i].length; enc++) {
        const sorted = [creds[i][enc], creds[j][enc]].sort(); // exactly as the prototype did
        for (const salt of strings) {
          keysOut.push(h(sorted.join("") + salt));
          keysOut.push(h(creds[i][enc] + creds[j][enc] + salt));
        }
      }
    }
  }
  // Single-credential and salt-only variants.
  for (const c of creds.flat()) for (const salt of strings) keysOut.push(h(c + salt));
  for (const salt of strings) keysOut.push(h(salt));
  return keysOut;
}

function tryChaCha(key, body) {
  try {
    return chacha20poly1305(key, new Uint8Array(12)).decrypt(body);
  } catch {
    return null;
  }
}

function tryAesGcm(key, blob) {
  // The prototype used AES-256-GCM with a 12-byte IV; try the blob as IV||ct||tag.
  if (blob.length < 12 + 16 + 1) return null;
  try {
    const d = createDecipheriv("aes-256-gcm", key, blob.subarray(0, 12));
    d.setAuthTag(blob.subarray(blob.length - 16));
    return Buffer.concat([d.update(blob.subarray(12, blob.length - 16)), d.final()]);
  } catch {
    return null;
  }
}

test("the prototype's own attack, replayed on a new file: keys hashed from stored values open nothing", async () => {
  const { ages } = everyPublicString();
  const candidates = candidateKeys();
  assert.ok(candidates.length > 1000, `only ${candidates.length} candidates`);
  let attempts = 0;
  for (const key of candidates) {
    for (const a of ages) {
      for (const s of a.stanzas) {
        // As the stanza key directly, and as PRF output fed through the real derivation.
        assert.equal(tryChaCha(key, s.body), null);
        assert.equal(tryChaCha(extract(sha256, Buffer.concat([key, key]), utf8(LABEL)), s.body), null);
        attempts += 2;
      }
      assert.equal(tryAesGcm(key, a.payload), null);
      attempts++;
    }
  }
  assert.ok(attempts > 10000);
});

test("the prototype's key as the payload passphrase opens nothing", async () => {
  const payload = armor.decode(stored.payload.join("\n") + "\n");
  const creds = credentialEncodings();
  const h = (s) => createHash("sha256").update(s).digest();
  const salts = [stored.vault_id, "", readAge(stored.payload).stanzas[0].args[1]];
  let n = 0;
  for (let i = 0; i < creds.length; i++) {
    for (let j = i + 1; j < creds.length; j++) {
      for (let enc = 0; enc < 3; enc++) {
        for (const salt of salts) {
          const k = h([creds[i][enc], creds[j][enc]].sort().join("") + salt);
          for (const pass of [k.toString("hex"), k.toString("base64")]) {
            const d = new Decrypter();
            d.addPassphrase(pass);
            await assert.rejects(d.decrypt(payload));
            n++;
          }
        }
      }
    }
  }
  assert.ok(n >= 54);
});

test("identical public data without the hardware secret fails: the key is not in the file", async () => {
  const vault = parseVault(file);
  // Counterfeit keys: same credential IDs, same identities, same RP ID, as read
  // from the file. Only the secret inside the hardware differs.
  const counterfeit = keys.map((k) => {
    const c = new SoftKey(`counterfeit of ${k.seed}`);
    c.credentialId = k.credentialId;
    c.identity = k.identity;
    return c;
  });
  const auth = async (identity, { first, second }) => {
    const c = counterfeit.find((x) => x.identity === identity);
    return { first: c.prf(first), second: c.prf(second) };
  };
  for (const k of vault.keys) await assert.rejects(checkKey(vault, k.label, auth), code("wrong-key"));
  await assert.rejects(openVault(vault, ["Key A", "Key B"], auth), code("wrong-key"));
});

// Every secret value that exists while a vault is made or opened, in every
// spelling a careless change might write it in, must be absent from the file:
// the vault secret, all eight shares, each key's hardware secrets, PRF outputs
// and stanza key, and every age file key.
function everySecretValue(created, opened) {
  const out = [["vault secret", created.secret]];
  const vault = created.vault;
  vault.keys.forEach((entry, i) => {
    const key = keys[i];
    const stanza = readAge(entry.share).stanzas[0];
    const { first, second } = prfInputs(base64nopad.decode(stanza.args[1]));
    const p1 = key.prf(first), p2 = key.prf(second);
    const k = stanzaKey({ first: p1, second: p2 });
    out.push([`${entry.label} CredRandom (UV)`, key.credRandomWithUV], [`${entry.label} CredRandom (no UV)`, key.credRandomWithoutUV]);
    out.push([`${entry.label} PRF 1`, p1], [`${entry.label} PRF 2`, p2], [`${entry.label} stanza key`, k]);
    out.push([`${entry.label} file key`, chacha20poly1305(k, new Uint8Array(12)).decrypt(stanza.body)]);
  });
  opened.shares.forEach((s, i) => out.push([`share ${i}`, s], [`share ${i} without x`, s.subarray(0, 32)]));
  opened.payload.spare_shares.forEach((s, i) => out.push([`spare share ${i}`, Buffer.from(s, "hex")]));
  return out;
}

function findLeaks(fileText, secrets) {
  const v = JSON.parse(fileText);
  const raw = Buffer.concat([v.payload, ...v.keys.map((k) => k.share)].map((l) => Buffer.from(armor.decode(l.join("\n") + "\n"))));
  const hays = [Buffer.from(fileText, "utf8"), raw];
  const found = [];
  for (const [name, value] of secrets) {
    const b = Buffer.from(value);
    const b64 = b.toString("base64").replace(/=+$/, "");
    const spellings = [b, b.toString("hex"), b.toString("hex").toUpperCase(), b64, b64.replace(/\+/g, "-").replace(/\//g, "_"), Buffer.from(b).reverse()];
    // base64 of the value at the three possible alignments inside a longer run
    for (const pad of [1, 2]) spellings.push(Buffer.concat([Buffer.alloc(pad), b]).toString("base64").slice(4, -4));
    for (const hay of hays) for (const sp of spellings) if (hay.includes(sp)) found.push(name);
  }
  return [...new Set(found)];
}

test("no secret value of any kind appears in the file", async () => {
  const fx = await makeVault(3);
  const vault = parseVault(fx.file);
  const auth = softAuthenticator(fx.keys);
  const shares = [];
  for (const k of vault.keys) shares.push((await unlockShare(vault, k.label, auth)).share);
  const opened = await openVault(vault, ["Key A", "Key B"], auth);
  const secrets = everySecretValue(fx.created, { shares, payload: opened.payload });
  assert.ok(secrets.length >= 1 + 3 * 6 + 3 * 2 + 5, "the list of secrets is complete");
  assert.ok(secrets.every(([, s]) => s.length >= 16 && s.some((b) => b !== 0)), "no secret was wiped before the search");
  assert.deepEqual(findLeaks(fx.file, secrets), []);

  // The search itself is tested: plant each secret in turn, in a place and a
  // spelling a faulty change might use, and it must be found.
  const plant = (fn) => {
    const v = JSON.parse(fx.file);
    fn(v);
    return JSON.stringify(v, null, 2);
  };
  const [, secret] = secrets[0];
  const share = shares[2];
  assert.deepEqual(findLeaks(plant((v) => (v.about += toHex(secret))), secrets), ["vault secret"]);
  assert.deepEqual(findLeaks(plant((v) => (v.vault_id = Buffer.from(secret).toString("base64"))), secrets), ["vault secret"]);
  assert.ok(findLeaks(plant((v) => (v.about = Buffer.from(share).toString("base64url"))), secrets).includes("share 2"));
  assert.ok(findLeaks(plant((v) => (v.keys[0].label = toHex(share.subarray(0, 32)))), secrets).includes("share 2 without x"));
  const inArmour = plant((v) => {
    const bytes = Buffer.concat([Buffer.from(armor.decode(v.payload.join("\n") + "\n")), Buffer.from(secret)]);
    v.payload = armor.encode(bytes).split("\n").filter((l) => l !== "");
  });
  assert.deepEqual(findLeaks(inArmour, secrets), ["vault secret"]);
  for (const [name, value] of secrets) {
    assert.ok(findLeaks(plant((v) => (v.about = `x${toHex(value)}x`)), secrets).includes(name), name);
  }
});
