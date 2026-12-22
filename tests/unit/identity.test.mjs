import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeIdentity, decodeIdentity } from "../../src/identity.js";
import { prfInputs, stanzaKey, LABEL } from "../../src/fido2prf.js";
import { toHex, fromHex } from "../../src/bytes.js";

// The example identity printed in the Typage README, produced by its own code.
const TYPAGE_EXAMPLE =
  "AGE-PLUGIN-FIDO2PRF-1Q9VGPY2E7S5FJJS3N7P03TZMMEJ94S6HYLDJLU8WVX2HP8SXQUGJUZ68LN6GP705662VS06UEX5J42W80NZT8Y2DQ8GTDN50VGATCNYLJ4HY2W5J67KYCTM858UFDCNUUDZ6U28WEMUKGVG9RNELRJDH8NFEP999Z8XFSS8XLS448A3TSQKWG9DMPL8ZCRRA02KSUC2UXTYDFNVYAE5KCMMRV9KXSMMNWJQKXATNVGTXV35G";

test("decodes and re-encodes the identity from the Typage documentation", () => {
  const id = decodeIdentity(TYPAGE_EXAMPLE);
  assert.equal(id.rpId, "localhost");
  assert.ok(id.credentialId.length >= 16);
  assert.ok(Array.isArray(id.transports));
  assert.equal(encodeIdentity(id), TYPAGE_EXAMPLE);
});

test("round trip for a range of credential ID lengths", () => {
  for (const len of [16, 23, 24, 32, 64, 255, 256, 300]) {
    const credentialId = Uint8Array.from({ length: len }, (_, i) => (i * 7) & 0xff);
    const s = encodeIdentity({ credentialId, rpId: "localhost", transports: ["usb", "nfc"] });
    const back = decodeIdentity(s);
    assert.equal(toHex(back.credentialId), toHex(credentialId));
    assert.deepEqual(back.transports, ["usb", "nfc"]);
  }
});

test("refuses malformed identities", () => {
  for (const bad of [null, "", "AGE-SECRET-KEY-1QQQ", TYPAGE_EXAMPLE.toLowerCase(), TYPAGE_EXAMPLE.slice(0, -1), TYPAGE_EXAMPLE + "Q", TYPAGE_EXAMPLE.slice(0, 60)]) {
    assert.throws(() => decodeIdentity(bad), undefined, String(bad));
  }
});

test("PRF inputs and stanza key follow the fido2prf definition", () => {
  const nonce = fromHex("000102030405060708090a0b0c0d0e0f");
  const { first, second } = prfInputs(nonce);
  const label = Buffer.from(LABEL);
  assert.equal(toHex(first), Buffer.concat([label, Buffer.of(1), nonce]).toString("hex"));
  assert.equal(toHex(second), Buffer.concat([label, Buffer.of(2), nonce]).toString("hex"));
  assert.throws(() => prfInputs(new Uint8Array(15)));
  assert.throws(() => stanzaKey({ first: new Uint8Array(32) }));
  assert.throws(() => stanzaKey({ first: new Uint8Array(32), second: new Uint8Array(31) }));
  assert.equal(stanzaKey({ first: new Uint8Array(32), second: new Uint8Array(32) }).length, 32);
});
