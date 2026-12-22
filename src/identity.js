// Encoding of age-plugin-fido2prf identity strings ("AGE-PLUGIN-FIDO2PRF-1...").
//
// An identity is NOT secret. It records which credential to ask for and under
// which relying party ID: bech32( CBOR uint 1 || CBOR bytes credentialId ||
// CBOR text rpId || CBOR array of text transports ). The format is the one
// used by Typage (age-encryption) and age-plugin-fido2prf.

import { bech32 } from "@scure/base";
import { concat, utf8, fromUtf8 } from "./bytes.js";

const PREFIX = "age-plugin-fido2prf-";
const MAX_LEN = 4096;

function head(major, n) {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  if (n < 0x10000) return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
  throw new Error("value too large");
}

function readHead(bytes, at, major) {
  if (at >= bytes.length) throw new Error("truncated identity");
  const b = bytes[at];
  if (b >> 5 !== major) throw new Error("unexpected identity field");
  const info = b & 0x1f;
  if (info < 24) return [info, at + 1];
  if (info === 24 && at + 1 < bytes.length) {
    if (bytes[at + 1] < 24) throw new Error("non-minimal identity encoding");
    return [bytes[at + 1], at + 2];
  }
  if (info === 25 && at + 2 < bytes.length) {
    const n = (bytes[at + 1] << 8) | bytes[at + 2];
    if (n < 0x100) throw new Error("non-minimal identity encoding");
    return [n, at + 3];
  }
  throw new Error("unsupported identity encoding");
}

function readBlob(bytes, at, major) {
  const [len, next] = readHead(bytes, at, major);
  if (next + len > bytes.length) throw new Error("truncated identity");
  return [bytes.subarray(next, next + len), next + len];
}

export function encodeIdentity({ credentialId, rpId, transports }) {
  const rp = utf8(rpId);
  const parts = [head(0, 1), head(2, credentialId.length), credentialId, head(3, rp.length), rp, head(4, transports.length)];
  for (const t of transports) {
    const tb = utf8(t);
    parts.push(head(3, tb.length), tb);
  }
  return bech32.encode(PREFIX, bech32.toWords(concat(...parts)), false).toUpperCase();
}

export function decodeIdentity(identity) {
  if (typeof identity !== "string" || identity.length > MAX_LEN || identity !== identity.toUpperCase()) {
    throw new Error("invalid identity");
  }
  const { prefix, words } = bech32.decode(identity.toLowerCase(), false);
  if (prefix !== PREFIX) throw new Error("not a fido2prf identity");
  const bytes = bech32.fromWords(words);
  let [version, at] = readHead(bytes, 0, 0);
  if (version !== 1) throw new Error("unsupported identity version");
  let credentialId, rp, count;
  [credentialId, at] = readBlob(bytes, at, 2);
  [rp, at] = readBlob(bytes, at, 3);
  [count, at] = readHead(bytes, at, 4);
  const transports = [];
  for (let i = 0; i < count; i++) {
    let t;
    [t, at] = readBlob(bytes, at, 3);
    transports.push(fromUtf8(t));
  }
  if (at !== bytes.length) throw new Error("trailing data in identity");
  if (credentialId.length < 16 || credentialId.length > 1023) throw new Error("invalid credential ID length");
  return { credentialId: Uint8Array.from(credentialId), rpId: fromUtf8(rp), transports };
}
