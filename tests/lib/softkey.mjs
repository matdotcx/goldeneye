// A software model of a hardware key's PRF, for tests only.
//
// CTAP2 hmac-secret: output = HMAC-SHA-256(CredRandom, salt), where the
// authenticator keeps two CredRandom values per credential, one used when the
// user was verified (PIN) and one when not. The WebAuthn prf extension sets
// salt = SHA-256("WebAuthn PRF" || 0x00 || input).
//
// The model is deterministic from a seed so that test vectors can be
// reproduced by another implementation.

import { createHash, createHmac } from "node:crypto";
import { encodeIdentity, decodeIdentity } from "../../src/identity.js";
import { toHex } from "../../src/bytes.js";
import { fail } from "../../src/errors.js";

const derive = (seed, what) => new Uint8Array(createHash("sha256").update(`goldeneye test key|${seed}|${what}`).digest());

export class SoftKey {
  constructor(seed, rpId = "localhost") {
    this.seed = seed;
    this.credentialId = derive(seed, "credential id");
    this.credRandomWithUV = derive(seed, "cred random with uv");
    this.credRandomWithoutUV = derive(seed, "cred random without uv");
    this.identity = encodeIdentity({ credentialId: this.credentialId, rpId, transports: ["usb"] });
    this.touches = 0;
  }

  prf(input, { userVerified = true } = {}) {
    const salt = createHash("sha256").update("WebAuthn PRF").update(Uint8Array.of(0)).update(input).digest();
    const credRandom = userVerified ? this.credRandomWithUV : this.credRandomWithoutUV;
    return new Uint8Array(createHmac("sha256", credRandom).update(salt).digest());
  }
}

// Build the evalPrf callback the core expects, backed by a set of soft keys.
// `present` limits which keys are "plugged in".
export function softAuthenticator(keys, { userVerified = true } = {}) {
  return async (identity, { first, second }) => {
    const want = toHex(decodeIdentity(identity).credentialId);
    const key = keys.find((k) => toHex(k.credentialId) === want);
    if (!key) throw fail("cancelled");
    key.touches++;
    return { first: key.prf(first, { userVerified }), second: key.prf(second, { userVerified }) };
  };
}
