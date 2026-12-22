import { test } from "node:test";
import assert from "node:assert/strict";
import { createVault, openVault, updateVault, addKey, checkKey, parseVault, serialiseVault, TOTAL_SHARES } from "../../src/vault.js";
import { SoftKey, softAuthenticator } from "../lib/softkey.mjs";
import { makeVault, code as codes, TEXT, TODAY } from "../lib/fixtures.mjs";

const code = (c) => codes(c);


for (const n of [2, 3, 4, 5]) {
  test(`every pair of ${n} keys opens the vault, in either order`, async () => {
    const { keys, entries, file } = await makeVault(n);
    const vault = parseVault(file);
    let pairs = 0;
    for (let i = 0; i < n; i++) {
      for (let j = 0; j < n; j++) {
        if (i === j) continue;
        // Only the two keys in use are plugged in.
        const opened = await openVault(vault, [entries[i].label, entries[j].label], softAuthenticator([keys[i], keys[j]]));
        assert.equal(opened.payload.text, TEXT);
        assert.deepEqual(opened.warnings, []);
        pairs++;
      }
    }
    assert.equal(pairs, n * (n - 1));
  });

  test(`no single key of ${n} opens the vault`, async () => {
    const { keys, entries, file } = await makeVault(n);
    const vault = parseVault(file);
    for (let i = 0; i < n; i++) {
      const alone = softAuthenticator([keys[i]]);
      // The same key twice is refused before any hardware is asked.
      await assert.rejects(openVault(vault, [entries[i].label, entries[i].label], alone), code("same-key"));
      // The key under its own name and any other name: the other share cannot be unwrapped.
      for (let j = 0; j < n; j++) {
        if (i === j) continue;
        await assert.rejects(openVault(vault, [entries[i].label, entries[j].label], alone), code("cancelled"));
      }
    }
  });
}

test("one key answering for two entries cannot open the vault", async () => {
  const { keys, entries, file } = await makeVault(3);
  const vault = parseVault(file);
  // A key that answers every request with its own secret, whatever credential is asked for.
  const impostor = async (_identity, { first, second }) => ({ first: keys[0].prf(first), second: keys[0].prf(second) });
  await assert.rejects(openVault(vault, [entries[0].label, entries[1].label], impostor), code("wrong-key"));
});

test("a key that skips user verification yields a different secret and is refused", async () => {
  const { keys, entries, file } = await makeVault(3);
  const vault = parseVault(file);
  await assert.rejects(
    openVault(vault, [entries[0].label, entries[1].label], softAuthenticator(keys, { userVerified: false })),
    code("wrong-key"),
  );
});

test("creation asks each key exactly once, opening asks two keys once each", async () => {
  const { keys, entries, file } = await makeVault(4);
  assert.deepEqual(keys.map((k) => k.touches), [1, 1, 1, 1]);
  await openVault(parseVault(file), [entries[1].label, entries[3].label], softAuthenticator(keys));
  assert.deepEqual(keys.map((k) => k.touches), [1, 2, 1, 2]);
});

test("checkKey proves one key works and reveals nothing", async () => {
  const { keys, entries, file } = await makeVault(3);
  const vault = parseVault(file);
  assert.equal(await checkKey(vault, entries[2].label, softAuthenticator([keys[2]])), true);
  await assert.rejects(checkKey(vault, entries[2].label, softAuthenticator([keys[1]])), code("cancelled"));
  const impostor = async (_i, { first, second }) => ({ first: keys[1].prf(first), second: keys[1].prf(second) });
  await assert.rejects(checkKey(vault, entries[2].label, impostor), code("wrong-key"));
});

test("updating the text needs only the two opening keys and bumps the generation", async () => {
  const { keys, entries, file } = await makeVault(3);
  const auth01 = softAuthenticator([keys[0], keys[1]]);
  const opened = await openVault(parseVault(file), [entries[0].label, entries[1].label], auth01);
  const updated = await updateVault(opened, { text: "DUMMY new text", today: "2027-01-01" });
  const file2 = serialiseVault(updated.vault);
  assert.equal(parseVault(file2).generation, 2);
  assert.deepEqual(keys.map((k) => k.touches), [2, 2, 1]);
  // Key C was absent for the update and still opens the new file.
  const reopened = await openVault(parseVault(file2), [entries[2].label, entries[0].label], softAuthenticator(keys));
  assert.equal(reopened.payload.text, "DUMMY new text");
  assert.equal(reopened.payload.generation, 2);
  assert.equal(reopened.payload.updated, "2027-01-01");
});

test("adding a key needs two existing keys and the new key only", async () => {
  const { keys, entries, file } = await makeVault(3);
  const newKey = new SoftKey("key-new");
  const opened = await openVault(parseVault(file), [entries[0].label, entries[1].label], softAuthenticator([keys[0], keys[1]]));
  const added = await addKey(opened, { label: "Key D", identity: newKey.identity, today: TODAY, evalPrf: softAuthenticator([newKey]) });
  const vault2 = parseVault(serialiseVault(added.vault));
  assert.equal(vault2.keys.length, 4);
  assert.equal(keys[2].touches, 1, "the absent key was never asked");
  // The new key opens with each old key, including the one that was absent.
  for (let i = 0; i < 3; i++) {
    const o = await openVault(vault2, ["Key D", entries[i].label], softAuthenticator([newKey, keys[i]]));
    assert.equal(o.payload.text, TEXT);
    assert.equal(o.payload.spare_shares.length, TOTAL_SHARES - 4);
  }
  // The new key alone does not.
  await assert.rejects(openVault(vault2, ["Key D", entries[0].label], softAuthenticator([newKey])), code("cancelled"));
  // Names and credentials must stay unique.
  await assert.rejects(addKey(opened, { label: "key a", identity: newKey.identity, today: TODAY, evalPrf: softAuthenticator([newKey]) }), code("invalid-input"));
  await assert.rejects(addKey(opened, { label: "Key E", identity: keys[2].identity, today: TODAY, evalPrf: softAuthenticator(keys) }), code("invalid-input"));
});

test("a vault holds at most TOTAL_SHARES keys", async () => {
  const { keys, entries, file } = await makeVault(TOTAL_SHARES);
  const opened = await openVault(parseVault(file), [entries[0].label, entries[1].label], softAuthenticator(keys));
  const extra = new SoftKey("one-too-many");
  await assert.rejects(addKey(opened, { label: "Extra", identity: extra.identity, today: TODAY, evalPrf: softAuthenticator([extra]) }), code("no-spare"));
  const tooMany = Array.from({ length: TOTAL_SHARES + 1 }, (_, i) => new SoftKey(`m-${i}`));
  await assert.rejects(
    createVault({ keys: tooMany.map((k, i) => ({ label: `K${i}`, identity: k.identity })), text: TEXT, rpId: "localhost", today: TODAY, evalPrf: softAuthenticator(tooMany) }),
    code("invalid-input"),
  );
});

test("creation refuses bad input", async () => {
  const a = new SoftKey("a"), b = new SoftKey("b"), other = new SoftKey("o", "example.org");
  const auth = softAuthenticator([a, b, other]);
  const base = { text: TEXT, rpId: "localhost", today: TODAY, evalPrf: auth };
  const k = (label, key) => ({ label, identity: key.identity });
  await assert.rejects(createVault({ ...base, keys: [k("A", a)] }), code("invalid-input"), "one key");
  await assert.rejects(createVault({ ...base, keys: [k("A", a), k("a", b)] }), code("invalid-input"), "duplicate names");
  await assert.rejects(createVault({ ...base, keys: [k("A", a), k("B", a)] }), code("invalid-input"), "same key twice");
  await assert.rejects(createVault({ ...base, keys: [k("A", a), k("B", other)] }), code("invalid-input"), "foreign RP ID");
  await assert.rejects(createVault({ ...base, keys: [k("A", a), k("<b>", b)] }), code("invalid-input"), "markup in a name");
  await assert.rejects(createVault({ ...base, keys: [k("A", a), k("B", b)], text: "" }), code("invalid-input"), "empty text");
  await assert.rejects(createVault({ ...base, keys: [k("A", a), k("B", b)], text: "x".repeat(70000) }), code("invalid-input"), "huge text");
  assert.deepEqual([a.touches, b.touches, other.touches], [0, 0, 0], "no key is asked before the input is valid");
});

test("non-ASCII text survives a round trip", async () => {
  const text = "DUMMY: pâté, naïve, 日本語, emoji-free — “quotes”\n\ttabbed";
  const { keys, entries, file } = await makeVault(2, text);
  const opened = await openVault(parseVault(file), [entries[1].label, entries[0].label], softAuthenticator(keys));
  assert.equal(opened.payload.text, text);
});

test("keys can be enrolled one at a time during creation, each handled once", async () => {
  const keys = [new SoftKey("e0"), new SoftKey("e1"), new SoftKey("e2")];
  const order = [];
  const auth = softAuthenticator(keys);
  const created = await createVault({
    keys: [{ label: "Key A" }, { label: "Key B" }, { label: "Key C" }],
    text: TEXT, rpId: "localhost", today: TODAY,
    enrol: async (label) => { order.push(`enrol ${label}`); return keys[label.charCodeAt(4) - 65].identity; },
    evalPrf: async (identity, inputs) => { order.push(`wrap ${keys.findIndex((k) => k.identity === identity)}`); return auth(identity, inputs); },
  });
  assert.deepEqual(order, ["enrol Key A", "wrap 0", "enrol Key B", "wrap 1", "enrol Key C", "wrap 2"]);
  const o = await openVault(parseVault(serialiseVault(created.vault)), ["Key C", "Key A"], auth);
  assert.equal(o.payload.text, TEXT);
});

test("the same key enrolled under two names is caught as soon as it happens", async () => {
  const keys = [new SoftKey("d0"), new SoftKey("d1")];
  const auth = softAuthenticator(keys);
  // Non-discoverable credentials differ on each enrolment, so the realistic duplicate is a repeated identity.
  await assert.rejects(
    createVault({
      keys: [{ label: "Key A" }, { label: "Key B" }, { label: "Key C" }],
      text: TEXT, rpId: "localhost", today: TODAY, evalPrf: auth,
      enrol: async (label) => (label === "Key C" ? keys[1] : keys[0]).identity,
    }),
    code("invalid-input"),
  );
  await assert.rejects(
    createVault({
      keys: [{ label: "Key A" }, { label: "Key B" }],
      text: TEXT, rpId: "localhost", today: TODAY, evalPrf: auth,
      enrol: async () => new SoftKey("x", "example.org").identity,
    }),
    code("invalid-input"),
  );
});
