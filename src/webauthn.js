// The only code that talks to hardware keys, through the browser's WebAuthn.
//
// Rules enforced here, on every call:
//   - user verification is required, and the UV bit of the answer is checked;
//   - only roaming hardware keys are asked for (no platform or synced passkeys);
//   - credentials are non-discoverable and carry the PRF extension;
//   - one physical key cannot be enrolled twice (excludeCredentials).

import { encodeIdentity, decodeIdentity } from "./identity.js";
import { fail, GoldeneyeError } from "./errors.js";
import { equal } from "./bytes.js";

const TIMEOUT_MS = 120000;
const FLAG_UV = 0x04;

function random(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export function environmentProblem() {
  if (location.protocol === "file:") return "opened-as-file";
  if (!globalThis.isSecureContext || !globalThis.PublicKeyCredential || !navigator.credentials) return "no-webauthn";
  return null;
}

export function currentRpId() {
  return location.hostname;
}

function toBytes(v) {
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  return null;
}

function translate(e) {
  if (e instanceof GoldeneyeError) return e;
  if (e && e.name === "InvalidStateError") {
    return new GoldeneyeError("already-enrolled", "This key is already enrolled in this vault. Each name needs a different physical key.", { cause: e });
  }
  return fail("cancelled", { cause: e });
}

function descriptors(identities) {
  return identities.map((s) => {
    const id = decodeIdentity(s);
    return { type: "public-key", id: id.credentialId, transports: id.transports };
  });
}

// Create a credential on the key now inserted. Returns its identity string.
// `existing` lists the identities already in the vault; a key holding any of
// them refuses, so the same key cannot end up with two shares.
export async function enrol(label, rpId, existing) {
  let cred;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: "Goldeneye", id: rpId },
        user: { id: random(16), name: `Goldeneye ${label}`, displayName: `Goldeneye ${label}` },
        challenge: random(32),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: "cross-platform",
          residentKey: "discouraged",
          requireResidentKey: false,
          userVerification: "required",
        },
        hints: ["security-key"],
        attestation: "none",
        excludeCredentials: descriptors(existing),
        extensions: { prf: {} },
        timeout: TIMEOUT_MS,
      },
    });
  } catch (e) {
    throw translate(e);
  }
  if (!cred || cred.authenticatorAttachment === "platform") throw fail("no-prf");
  if (cred.getClientExtensionResults().prf?.enabled !== true) throw fail("no-prf");
  const authData = toBytes(cred.response.getAuthenticatorData());
  if (!authData || authData.length < 37 || !(authData[32] & FLAG_UV)) throw fail("no-user-verification");
  const transports = (cred.response.getTransports?.() ?? []).filter((t) => /^[a-z-]{1,16}$/.test(t)).sort();
  return encodeIdentity({ credentialId: new Uint8Array(cred.rawId), rpId, transports });
}

// evalPrf for the core: evaluate the PRF of one named credential at two inputs.
export async function evalPrf(identity, { first, second }) {
  const id = decodeIdentity(identity);
  if (id.rpId !== currentRpId()) throw fail("wrong-origin");
  let assertion;
  try {
    assertion = await navigator.credentials.get({
      publicKey: {
        rpId: id.rpId,
        challenge: random(32),
        allowCredentials: descriptors([identity]),
        userVerification: "required",
        hints: ["security-key"],
        extensions: { prf: { eval: { first, second } } },
        timeout: TIMEOUT_MS,
      },
    });
  } catch (e) {
    throw translate(e);
  }
  if (!assertion || !equal(new Uint8Array(assertion.rawId), id.credentialId)) throw fail("cancelled");
  const authData = toBytes(assertion.response.authenticatorData);
  if (!authData || authData.length < 37 || !(authData[32] & FLAG_UV)) throw fail("no-user-verification");
  const results = assertion.getClientExtensionResults().prf?.results;
  const out = { first: toBytes(results?.first), second: toBytes(results?.second) };
  if (!out.first || !out.second || out.first.length !== 32 || out.second.length !== 32) throw fail("no-prf");
  // Copy, so that the core can wipe its own buffers.
  return { first: Uint8Array.from(out.first), second: Uint8Array.from(out.second) };
}
