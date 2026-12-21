// The Goldeneye vault: a two-of-N construction made only of standard parts.
//
//   secret  = 32 random bytes
//   shares  = Shamir split of secret, threshold 2 (shamir-secret-sharing)
//   key i   = an age file holding share i, wrapped with a fido2prf stanza to
//             hardware key i
//   payload = an age file encrypted with the passphrase hex(secret) (scrypt
//             stanza), holding the text and an authenticated copy of the
//             vault's description
//
// docs/FORMAT.md is the specification; this file must agree with it. Nothing
// here talks to hardware: `evalPrf(identity, {first, second})` is supplied by
// the caller and returns the two PRF outputs.

import { Encrypter, Decrypter, armor } from "age-encryption";
import { split, combine } from "shamir-secret-sharing";
import { PrfRecipient, PrfIdentity } from "./fido2prf.js";
import { decodeIdentity, encodeIdentity } from "./identity.js";
import { GoldeneyeError, fail } from "./errors.js";
import { toHex, fromHex, utf8, fromUtf8, wipe } from "./bytes.js";

export const FORMAT = "goldeneye-vault";
export const PAYLOAD_FORMAT = "goldeneye-payload";
export const VERSION = 1;
export const THRESHOLD = 2;
export const TOTAL_SHARES = 8; // keys plus spares; the most keys one vault can ever hold
export const SECRET_LEN = 32;
export const SHARE_LEN = SECRET_LEN + 1;
export const MAX_TEXT_BYTES = 64 * 1024;
export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_LABEL_CHARS = 40;
// The passphrase is 256 random bits, so scrypt adds nothing; the factor is kept
// low so that opening is instant on any device.
export const SCRYPT_LOG_N = 10;

export const ABOUT =
  "This is a Goldeneye vault. It holds a small amount of encrypted text. Any two of the hardware keys named " +
  "below, each with its PIN, can open it; one key alone cannot. It is opened with the Goldeneye page or the " +
  "Goldeneye recovery tool kept with this file. The format is public: see docs/FORMAT.md in the Goldeneye source.";

const ARMOR_BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----";
const ARMOR_END = "-----END AGE ENCRYPTED FILE-----";

// ---------------------------------------------------------------- validation

function isPlainObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hasExactly(obj, names) {
  const keys = Object.keys(obj);
  return keys.length === names.length && names.every((n) => Object.hasOwn(obj, n));
}

export function isValidLabel(label) {
  return (
    typeof label === "string" &&
    label.length >= 1 &&
    [...label].length <= MAX_LABEL_CHARS &&
    label === label.trim() &&
    // Letters, digits, spaces and simple punctuation only, in any script.
    /^[\p{L}\p{N} ._'()#-]+$/u.test(label) &&
    label === label.normalize("NFC")
  );
}

function isValidDate(s) {
  return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s);
}

function isValidRpId(s) {
  return typeof s === "string" && s.length <= 253 && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(s);
}

function isValidGeneration(n) {
  return Number.isSafeInteger(n) && n >= 1;
}

function isArmorLines(lines) {
  return (
    Array.isArray(lines) &&
    lines.length >= 3 &&
    lines.length <= 2048 &&
    lines[0] === ARMOR_BEGIN &&
    lines[lines.length - 1] === ARMOR_END &&
    lines.slice(1, -1).every((l) => typeof l === "string" && /^[A-Za-z0-9+/=]{1,64}$/.test(l))
  );
}

function checkKeyList(keys, rpId, extraFields) {
  if (!Array.isArray(keys) || keys.length < THRESHOLD || keys.length > TOTAL_SHARES) return false;
  const labels = new Set();
  const credentials = new Set();
  for (const k of keys) {
    if (!isPlainObject(k) || !hasExactly(k, ["label", "identity", ...extraFields])) return false;
    if (!isValidLabel(k.label)) return false;
    let id;
    try {
      id = decodeIdentity(k.identity);
    } catch {
      return false;
    }
    if (id.rpId !== rpId) return false;
    labels.add(k.label.toLowerCase());
    credentials.add(toHex(id.credentialId));
  }
  return labels.size === keys.length && credentials.size === keys.length;
}

// Parse and strictly validate the text of a vault file. Anything unexpected is
// refused: a file either matches the specification exactly or is not used.
export function parseVault(text) {
  if (typeof text !== "string") throw fail("not-a-vault");
  if (text.length > MAX_FILE_BYTES) throw fail("too-large");
  let v;
  try {
    v = JSON.parse(text);
  } catch (cause) {
    throw fail("not-a-vault", { cause });
  }
  if (!isPlainObject(v) || v.format !== FORMAT) throw fail("not-a-vault");
  if (v.version !== VERSION) throw fail("unsupported-version");
  const ok =
    hasExactly(v, ["format", "version", "about", "vault_id", "generation", "updated", "threshold", "rp_id", "keys", "payload"]) &&
    typeof v.about === "string" &&
    v.about.length <= 2000 &&
    typeof v.vault_id === "string" &&
    /^[0-9a-f]{32}$/.test(v.vault_id) &&
    isValidGeneration(v.generation) &&
    isValidDate(v.updated) &&
    v.threshold === THRESHOLD &&
    isValidRpId(v.rp_id) &&
    checkKeyList(v.keys, v.rp_id, ["share"]) &&
    v.keys.every((k) => isArmorLines(k.share)) &&
    isArmorLines(v.payload);
  if (!ok) throw fail("malformed-vault");
  return v;
}

export function serialiseVault(vault) {
  const text = JSON.stringify(vault, null, 2) + "\n";
  parseVault(text); // never hand out a file this code would refuse to read
  return text;
}

function parsePayload(bytes) {
  let p;
  try {
    p = JSON.parse(fromUtf8(bytes));
  } catch (cause) {
    throw fail("payload-failed", { cause });
  }
  const ok =
    isPlainObject(p) &&
    p.format === PAYLOAD_FORMAT &&
    p.version === VERSION &&
    hasExactly(p, ["format", "version", "vault_id", "generation", "updated", "rp_id", "keys", "spare_shares", "text"]) &&
    typeof p.vault_id === "string" &&
    isValidGeneration(p.generation) &&
    isValidDate(p.updated) &&
    isValidRpId(p.rp_id) &&
    checkKeyList(p.keys, p.rp_id, []) &&
    Array.isArray(p.spare_shares) &&
    p.keys.length + p.spare_shares.length <= TOTAL_SHARES &&
    p.spare_shares.every((s) => typeof s === "string" && /^[0-9a-f]+$/.test(s) && s.length === 2 * SHARE_LEN) &&
    typeof p.text === "string";
  if (!ok) throw fail("payload-failed");
  return p;
}

// ------------------------------------------------------------------ age glue

function toArmorLines(bytes) {
  return armor.encode(bytes).split("\n").filter((l) => l !== "");
}

function fromArmorLines(lines) {
  return armor.decode(lines.join("\n") + "\n");
}

async function wrapShare(share, identity, evalPrf) {
  const e = new Encrypter();
  e.addRecipient(new PrfRecipient(identity, evalPrf));
  return toArmorLines(await e.encrypt(share));
}

async function unwrapShare(lines, identity, evalPrf) {
  const d = new Decrypter();
  d.addIdentity(new PrfIdentity(identity, evalPrf));
  let share;
  try {
    share = await d.decrypt(fromArmorLines(lines));
  } catch (cause) {
    if (cause instanceof GoldeneyeError) throw cause; // from evalPrf: say what really happened
    throw fail("wrong-key", { cause });
  }
  if (share.length !== SHARE_LEN) throw fail("wrong-key");
  return share;
}

async function sealPayload(payload, secret) {
  const e = new Encrypter();
  e.setScryptWorkFactor(SCRYPT_LOG_N);
  e.setPassphrase(toHex(secret));
  return toArmorLines(await e.encrypt(utf8(JSON.stringify(payload))));
}

async function openPayload(lines, secret) {
  const d = new Decrypter();
  d.addPassphrase(toHex(secret));
  try {
    return parsePayload(await d.decrypt(fromArmorLines(lines)));
  } catch (cause) {
    if (cause instanceof GoldeneyeError) throw cause;
    throw fail("payload-failed", { cause });
  }
}

// ---------------------------------------------------------------- operations

// A syntactically valid identity that no key holds, used only to validate a
// first enrolled key on its own with the same checks as a full list.
const PLACEHOLDER = (rpId) => encodeIdentity({ credentialId: new Uint8Array(16), rpId, transports: [] });

function checkText(text) {
  if (typeof text !== "string" || text.length === 0 || utf8(text).length > MAX_TEXT_BYTES) {
    throw new GoldeneyeError("invalid-input", `The text must not be empty and must be at most ${MAX_TEXT_BYTES / 1024} KiB.`);
  }
}

function checkNewKeys(keys, rpId) {
  if (!checkKeyList(keys, rpId, [])) {
    throw new GoldeneyeError(
      "invalid-input",
      `A vault needs between ${THRESHOLD} and ${TOTAL_SHARES} keys, each with a different, simple name.`,
    );
  }
}

function header(payload, shares, payloadLines) {
  return {
    format: FORMAT,
    version: VERSION,
    about: ABOUT,
    vault_id: payload.vault_id,
    generation: payload.generation,
    updated: payload.updated,
    threshold: THRESHOLD,
    rp_id: payload.rp_id,
    keys: payload.keys.map((k, i) => ({ label: k.label, identity: k.identity, share: shares[i] })),
    payload: payloadLines,
  };
}

// Create a new vault. Every key must be present: each is asked once to wrap
// its share. `keys` is [{label, identity}]. If an entry has no identity yet,
// `enrol(label)` is called to create its credential just before it is used, so
// that each key is handled once and then put away.
export async function createVault({ keys, text, rpId, today, evalPrf, enrol }) {
  if (!isValidRpId(rpId) || !isValidDate(today)) throw fail("invalid-input");
  const badList = new GoldeneyeError(
    "invalid-input",
    `A vault needs between ${THRESHOLD} and ${TOTAL_SHARES} keys, each with a different, simple name.`,
  );
  if (!Array.isArray(keys) || keys.length < THRESHOLD || keys.length > TOTAL_SHARES) throw badList;
  if (!keys.every((k) => isPlainObject(k) && isValidLabel(k.label))) throw badList;
  if (new Set(keys.map((k) => k.label.toLowerCase())).size !== keys.length) throw badList;
  if (keys.every((k) => k.identity !== undefined)) checkNewKeys(keys, rpId); // nothing is asked of any key before this
  checkText(text);
  const secret = globalThis.crypto.getRandomValues(new Uint8Array(SECRET_LEN));
  const shares = await split(secret, TOTAL_SHARES, THRESHOLD);
  const enrolled = [];
  const wrapped = [];
  for (let i = 0; i < keys.length; i++) {
    const identity = keys[i].identity ?? (await enrol(keys[i].label, enrolled.map((k) => k.identity)));
    enrolled.push({ label: keys[i].label, identity });
    // Checked as we go, so that the same key enrolled under two names is caught at once.
    if (enrolled.length >= THRESHOLD) checkNewKeys(enrolled, rpId);
    else if (!checkKeyList([enrolled[0], { label: "placeholder", identity: PLACEHOLDER(rpId) }], rpId, [])) throw badList;
    wrapped.push(await wrapShare(shares[i], identity, evalPrf));
  }
  checkNewKeys(enrolled, rpId);
  const payload = {
    format: PAYLOAD_FORMAT,
    version: VERSION,
    vault_id: toHex(globalThis.crypto.getRandomValues(new Uint8Array(16))),
    generation: 1,
    updated: today,
    rp_id: rpId,
    keys: enrolled,
    spare_shares: shares.slice(keys.length).map(toHex),
    text,
  };
  const vault = header(payload, wrapped, await sealPayload(payload, secret));
  wipe(...shares);
  return { vault, secret, payload, warnings: [] };
}

function findKey(vault, label) {
  const key = vault.keys.find((k) => k.label === label);
  if (!key) throw new GoldeneyeError("invalid-input", "There is no key with that name in this vault.");
  return key;
}

// Prove that one key, its PIN and this copy of the file still work together,
// without revealing anything. One share says nothing about the secret.
export async function checkKey(vault, label, evalPrf) {
  const key = findKey(vault, label);
  const share = await unwrapShare(key.share, key.identity, evalPrf);
  wipe(share);
  return true;
}

// Unlock one key's share. The result is opaque to callers and useless alone.
export async function unlockShare(vault, label, evalPrf) {
  const key = findKey(vault, label);
  return { label, share: await unwrapShare(key.share, key.identity, evalPrf) };
}

// Finish opening with two unlocked shares from different keys.
export async function openWithShares(vault, unlocked) {
  if (!Array.isArray(unlocked) || unlocked.length !== THRESHOLD) throw fail("invalid-input");
  if (unlocked[0].label === unlocked[1].label) throw fail("same-key");
  const [s1, s2] = unlocked.map((u) => u.share);
  let secret;
  try {
    secret = await combine([s1, s2]);
  } catch (cause) {
    throw fail("payload-failed", { cause });
  } finally {
    wipe(s1, s2);
  }
  const payload = await openPayload(vault.payload, secret);
  if (payload.vault_id !== vault.vault_id || payload.rp_id !== vault.rp_id) throw fail("payload-mismatch");
  // The outer description of the file is not authenticated; the copy inside
  // the payload is. Tell the reader if they differ, and trust the inner one.
  const warnings = [];
  if (payload.generation !== vault.generation || payload.updated !== vault.updated) warnings.push("header-version-altered");
  const inner = JSON.stringify(payload.keys);
  const outer = JSON.stringify(vault.keys.map((k) => ({ label: k.label, identity: k.identity })));
  if (inner !== outer) warnings.push("header-keys-altered");
  return { vault, secret, payload, warnings };
}

// Open a vault with two different keys.
export async function openVault(vault, labels, evalPrf) {
  if (!Array.isArray(labels) || labels.length !== THRESHOLD) throw fail("invalid-input");
  if (labels[0] === labels[1]) throw fail("same-key");
  findKey(vault, labels[1]);
  const first = await unlockShare(vault, labels[0], evalPrf);
  const second = await unlockShare(vault, labels[1], evalPrf);
  return openWithShares(vault, [first, second]);
}

function assertOpened(opened) {
  if (!opened || !(opened.secret instanceof Uint8Array) || opened.secret.length !== SECRET_LEN) throw fail("invalid-input");
  if (opened.warnings.length > 0) {
    throw new GoldeneyeError(
      "malformed-vault",
      "This copy of the file has been altered, so it cannot be changed. Copy the text out and create a new vault.",
    );
  }
}

// Replace the text. Needs an opened vault, that is, two keys. The shares are
// untouched, so no other key needs to be present.
export async function updateVault(opened, { text, today }) {
  assertOpened(opened);
  checkText(text);
  if (!isValidDate(today)) throw fail("invalid-input");
  const payload = { ...opened.payload, generation: opened.payload.generation + 1, updated: today, text };
  const vault = header(payload, opened.vault.keys.map((k) => k.share), await sealPayload(payload, opened.secret));
  return { vault, secret: opened.secret, payload, warnings: [] };
}

// Add a key. Needs an opened vault (two existing keys) and the new key, which
// is asked once to wrap one of the spare shares kept inside the payload.
export async function addKey(opened, { label, identity, today, evalPrf }) {
  assertOpened(opened);
  if (!isValidDate(today)) throw fail("invalid-input");
  const keys = [...opened.payload.keys, { label, identity }];
  if (opened.payload.spare_shares.length === 0 || keys.length > TOTAL_SHARES) throw fail("no-spare");
  checkNewKeys(keys, opened.payload.rp_id);
  const [spare, ...rest] = opened.payload.spare_shares;
  const share = fromHex(spare);
  const wrapped = await wrapShare(share, identity, evalPrf);
  wipe(share);
  const payload = { ...opened.payload, generation: opened.payload.generation + 1, updated: today, keys, spare_shares: rest };
  const shares = [...opened.vault.keys.map((k) => k.share), wrapped];
  const vault = header(payload, shares, await sealPayload(payload, opened.secret));
  return { vault, secret: opened.secret, payload, warnings: [] };
}
