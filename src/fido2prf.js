// The age "fido2prf" stanza, as implemented by Typage and age-plugin-fido2prf.
//
//   -> age-encryption.org/fido2prf <base64 nonce, 16 bytes>
//   <ChaCha20-Poly1305(key, zero nonce, file key)>
//
//   key = HKDF-Extract(salt = label, ikm = PRF(label || 0x01 || nonce) ||
//                                          PRF(label || 0x02 || nonce))
//
// PRF is the WebAuthn prf extension evaluated WITH user verification. This
// module holds no WebAuthn code: the caller supplies `evalPrf(identity,
// {first, second})`, which is the browser in the page and a software model in
// the tests. Typage's own WebAuthn classes are not used because they cannot
// check the user-verification flag and are marked experimental; the stanza they
// produce is the same.

import { Stanza } from "age-encryption";
import { extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { base64nopad } from "@scure/base";
import { concat, utf8, wipe } from "./bytes.js";

export const LABEL = "age-encryption.org/fido2prf";
const NONCE_LEN = 16;
const FILE_KEY_LEN = 16;
const ZERO_NONCE = new Uint8Array(12);

export function prfInputs(nonce) {
  if (nonce.length !== NONCE_LEN) throw new Error("invalid fido2prf nonce");
  const label = utf8(LABEL);
  return {
    first: concat(label, Uint8Array.of(1), nonce),
    second: concat(label, Uint8Array.of(2), nonce),
  };
}

export function stanzaKey(results) {
  const { first, second } = results ?? {};
  if (!(first instanceof Uint8Array) || !(second instanceof Uint8Array) || first.length !== 32 || second.length !== 32) {
    throw new Error("the authenticator did not return two 32-byte PRF outputs");
  }
  const ikm = concat(first, second);
  const key = extract(sha256, ikm, utf8(LABEL));
  wipe(ikm);
  return key;
}

function randomNonce() {
  return globalThis.crypto.getRandomValues(new Uint8Array(NONCE_LEN));
}

// An age Recipient: wraps a file key to one credential. Needs the key present.
export class PrfRecipient {
  constructor(identity, evalPrf) {
    this.identity = identity;
    this.evalPrf = evalPrf;
  }

  async wrapFileKey(fileKey) {
    const nonce = randomNonce();
    const key = stanzaKey(await this.evalPrf(this.identity, prfInputs(nonce)));
    const body = chacha20poly1305(key, ZERO_NONCE).encrypt(fileKey);
    wipe(key);
    return [new Stanza([LABEL, base64nopad.encode(nonce)], body)];
  }
}

// An age Identity: unwraps a file key with one credential.
export class PrfIdentity {
  constructor(identity, evalPrf) {
    this.identity = identity;
    this.evalPrf = evalPrf;
  }

  async unwrapFileKey(stanzas) {
    const ours = stanzas.filter((s) => s.args[0] === LABEL);
    // Goldeneye writes exactly one stanza per share file. Refusing anything
    // else means one touch of a key can never be spent on an unexpected input.
    if (ours.length !== 1 || stanzas.length !== 1 || ours[0].args.length !== 2) return null;
    let nonce;
    try {
      nonce = base64nopad.decode(ours[0].args[1]);
    } catch {
      return null;
    }
    if (nonce.length !== NONCE_LEN || ours[0].body.length !== FILE_KEY_LEN + 16) return null;
    const key = stanzaKey(await this.evalPrf(this.identity, prfInputs(nonce)));
    try {
      return chacha20poly1305(key, ZERO_NONCE).decrypt(ours[0].body);
    } catch {
      return null;
    } finally {
      wipe(key);
    }
  }
}
