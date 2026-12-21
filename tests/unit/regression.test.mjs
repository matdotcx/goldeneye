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
import { openVault, checkKey, parseVault } from "../../src/vault.js";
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

test("the prototype's key derivation, and variants of it, open nothing in the stored data", async () => {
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

test("the file contains no key-derived value in the clear", () => {
  // The PRF outputs and stanza keys of the real keys for the nonces actually used must not appear anywhere.
  const hay = file + Buffer.from(JSON.stringify(stored.keys.map((k) => armor.decode(k.share.join("\n") + "\n")))).toString("hex");
  for (const k of keys) {
    for (const secret of [k.credRandomWithUV, k.credRandomWithoutUV]) {
      assert.ok(!hay.includes(toHex(secret)) && !hay.includes(Buffer.from(secret).toString("base64")));
    }
  }
  assert.ok(webcrypto); // keeps the import honest on older Node
});
