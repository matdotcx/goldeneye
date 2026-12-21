// The committed vectors must stay readable for ever. This test does not
// regenerate them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { openVault, parseVaultBytes } from "../../src/vault.js";
import { SoftKey, softAuthenticator } from "../lib/softkey.mjs";
import { code } from "../lib/fixtures.mjs";

const dir = new URL("../../test-vectors/v1/", import.meta.url);
const read = (name) => readFileSync(new URL(name, dir), "utf8");
const vaultFrom = (name) => parseVaultBytes(new Uint8Array(readFileSync(new URL(name, dir))));
const vectors = JSON.parse(read("vectors.json"));
const keys = ["alpha", "bravo", "charlie", "delta"].map((s) => new SoftKey(`vector-${s}`));
const auth = softAuthenticator(keys);

for (const [name, want] of Object.entries(vectors.files)) {
  test(`vector ${name} opens with every pair`, async () => {
    const vault = vaultFrom(name);
    const labels = vault.keys.map((k) => k.label);
    for (const a of labels) {
      for (const b of labels) {
        if (a === b) continue;
        const o = await openVault(vault, [a, b], auth);
        assert.equal(o.payload.text, want.text);
        assert.equal(o.payload.generation, want.generation);
        assert.equal(o.payload.updated, want.updated);
        assert.deepEqual(o.payload.keys.map((k) => k.label), want.keys);
        assert.deepEqual(o.warnings, want.warnings ?? []);
      }
    }
  });
}

for (const [name, { expect, open }] of Object.entries(vectors.negative)) {
  test(`negative vector ${name} fails with ${expect}`, async () => {
    await assert.rejects(async () => openVault(vaultFrom(`negative/${name}`), open, auth), code(expect));
  });
}

test("the software key model matches the published secrets", () => {
  const published = vectors["vault-gen3-4keys.json"].keys;
  for (const [i, k] of keys.entries()) {
    assert.equal(Buffer.from(k.credRandomWithUV).toString("hex"), published[i].cred_random_with_uv);
    assert.equal(k.identity, published[i].identity);
  }
});
