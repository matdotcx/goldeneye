// The page's own checks on what a browser hands back from a hardware key.
//
// The browser tests cannot reach these: Chromium's virtual key, told not to
// verify the user, refuses the request itself, so the page's check of the
// user-verification flag never runs there. The independent review showed
// that both checks could be deleted with every browser test still passing.
// Here the browser is replaced by a stand-in that answers as told.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { enrol, evalPrf } from "../../src/webauthn.js";
import { SoftKey } from "../lib/softkey.mjs";
import { code } from "../lib/fixtures.mjs";

const key = new SoftKey("webauthn-unit");
const inputs = { first: new Uint8Array(44).fill(1), second: new Uint8Array(44).fill(2) };
const UP = 0x01, UV = 0x04, AT = 0x40, ED = 0x80;

const authData = (flags, extra = 0) => {
  const d = new Uint8Array(37 + extra);
  d[32] = flags;
  return d;
};

let calls;
function browser({ get, create }) {
  calls = [];
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      credentials: {
        get: async (o) => { calls.push(["get", o]); return get(o); },
        create: async (o) => { calls.push(["create", o]); return create(o); },
      },
    },
  });
  globalThis.location = { hostname: "localhost", protocol: "http:" };
}

const assertion = ({ flags = UP | UV | ED, rawId = key.credentialId, results, data } = {}) => ({
  rawId: Uint8Array.from(rawId).buffer,
  response: { authenticatorData: (data ?? authData(flags)).buffer },
  getClientExtensionResults: () => ({ prf: { results: results ?? { first: key.prf(inputs.first).buffer, second: key.prf(inputs.second).buffer } } }),
});

const credential = ({ flags = UP | UV | AT, enabled = true, attachment = "cross-platform" } = {}) => ({
  rawId: Uint8Array.from(key.credentialId).buffer,
  authenticatorAttachment: attachment,
  response: { getAuthenticatorData: () => authData(flags, 60).buffer, getTransports: () => ["usb"] },
  getClientExtensionResults: () => ({ prf: { enabled } }),
});

beforeEach(() => browser({ get: () => assertion(), create: () => credential() }));

test("a verified answer is accepted and the outputs returned", async () => {
  const out = await evalPrf(key.identity, inputs);
  assert.deepEqual(out.first, key.prf(inputs.first));
  assert.deepEqual(out.second, key.prf(inputs.second));
});

test("every request demands user verification and names exactly one credential", async () => {
  await evalPrf(key.identity, inputs);
  const o = calls[0][1].publicKey;
  assert.equal(o.userVerification, "required");
  assert.equal(o.rpId, "localhost");
  assert.equal(o.allowCredentials.length, 1);
  assert.deepEqual(new Uint8Array(o.allowCredentials[0].id), key.credentialId);
  assert.deepEqual(o.extensions, { prf: { eval: inputs } });
});

test("an answer without the user-verification flag is refused, whatever else it carries", async () => {
  for (const flags of [UP | ED, UP, ED, 0, 0xff & ~UV]) {
    browser({ get: () => assertion({ flags }) });
    await assert.rejects(evalPrf(key.identity, inputs), code("no-user-verification"), `flags ${flags.toString(2)}`);
  }
});

test("truncated or missing authenticator data is refused", async () => {
  for (const data of [new Uint8Array(0), new Uint8Array(32), new Uint8Array(36).fill(0xff)]) {
    browser({ get: () => assertion({ data }) });
    await assert.rejects(evalPrf(key.identity, inputs), code("no-user-verification"));
  }
});

test("an answer from a different credential is refused", async () => {
  browser({ get: () => assertion({ rawId: new SoftKey("another").credentialId }) });
  await assert.rejects(evalPrf(key.identity, inputs), code("cancelled"));
});

test("missing, short or single PRF outputs are refused", async () => {
  const good = key.prf(inputs.first).buffer;
  for (const results of [{}, { first: good }, { first: good, second: new ArrayBuffer(31) }, { first: new ArrayBuffer(0), second: good }]) {
    browser({ get: () => assertion({ results }) });
    await assert.rejects(evalPrf(key.identity, inputs), code("no-prf"));
  }
  browser({ get: () => ({ ...assertion(), getClientExtensionResults: () => ({}) }) });
  await assert.rejects(evalPrf(key.identity, inputs), code("no-prf"));
});

test("a vault made for another address is not attempted at all", async () => {
  const elsewhere = new SoftKey("elsewhere", "example.org");
  await assert.rejects(evalPrf(elsewhere.identity, inputs), code("wrong-origin"));
  assert.equal(calls.length, 0);
});

test("a refusal by the browser is reported as the key not being used", async () => {
  browser({ get: () => { throw Object.assign(new Error("nope"), { name: "NotAllowedError" }); } });
  await assert.rejects(evalPrf(key.identity, inputs), code("cancelled"));
});

test("enrolment demands a roaming key, user verification, PRF and no second enrolment", async () => {
  const other = new SoftKey("already there");
  const identity = await enrol("Key A", "localhost", [other.identity]);
  assert.equal(identity, key.identity);
  const o = calls[0][1].publicKey;
  assert.equal(o.authenticatorSelection.userVerification, "required");
  assert.equal(o.authenticatorSelection.authenticatorAttachment, "cross-platform");
  assert.equal(o.authenticatorSelection.residentKey, "discouraged");
  assert.deepEqual(o.extensions, { prf: {} });
  assert.equal(o.excludeCredentials.length, 1);
  assert.deepEqual(new Uint8Array(o.excludeCredentials[0].id), other.credentialId);
});

test("enrolment without the user-verification flag is refused", async () => {
  browser({ create: () => credential({ flags: UP | AT }) });
  await assert.rejects(enrol("Key A", "localhost", []), code("no-user-verification"));
});

test("enrolment without PRF, or on a built-in authenticator, is refused", async () => {
  browser({ create: () => credential({ enabled: false }) });
  await assert.rejects(enrol("Key A", "localhost", []), code("no-prf"));
  browser({ create: () => credential({ attachment: "platform" }) });
  await assert.rejects(enrol("Key A", "localhost", []), code("no-prf"));
});

test("a key that already holds one of the vault's credentials is reported as already enrolled", async () => {
  browser({ create: () => { throw Object.assign(new Error("excluded"), { name: "InvalidStateError" }); } });
  await assert.rejects(enrol("Key B", "localhost", [key.identity]), code("already-enrolled"));
});
