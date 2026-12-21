// Do the tests have teeth? Each entry below removes one safety check from a
// copy of the source. The unit tests must then fail. If they still pass, the
// check is untested, and this script fails.
//
// This exists because the independent review deleted two checks and wrote the
// vault secret into the file, and the tests of the time passed regardless.
import { cpSync, mkdtempSync, readFileSync, writeFileSync, symlinkSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

const mutations = [
  ["page accepts an answer without user verification", "src/webauthn.js",
    `if (!authData || authData.length < 37 || !(authData[32] & FLAG_UV)) throw fail("no-user-verification");\n  const results`,
    `const results`],
  ["page accepts an enrolment without user verification", "src/webauthn.js",
    `if (!authData || authData.length < 37 || !(authData[32] & FLAG_UV)) throw fail("no-user-verification");\n  const transports`,
    `const transports`],
  ["page accepts an answer from another credential", "src/webauthn.js",
    `!equal(new Uint8Array(assertion.rawId), id.credentialId)`, `false`],
  ["a share at position zero is accepted", "src/vault.js",
    `share.length === SHARE_LEN && share[SHARE_LEN - 1] !== 0`, `share.length === SHARE_LEN`],
  ["two shares at the same position are accepted", "src/vault.js",
    ` || s1[SHARE_LEN - 1] === s2[SHARE_LEN - 1]) throw`, `) throw`],
  ["non-canonical vault text is accepted", "src/vault.js", `text === canonicalText(v);`, `true;`],
  ["non-canonical payload is accepted", "src/vault.js", `equal(bytes, utf8(canonicalPayload(p)));`, `true;`],
  ["any threshold is accepted", "src/vault.js", `v.threshold === THRESHOLD &&`, ``],
  ["any about text is accepted", "src/vault.js", `v.about === ABOUT &&`, `typeof v.about === "string" &&`],
  ["any scrypt work factor is accepted", "src/vault.js",
    `if (!PAYLOAD_HEADER.test(String.fromCharCode(...file.subarray(0, 160)))) throw fail("payload-failed");`, ``],
  ["a payload from another vault id is accepted", "src/vault.js",
    `if (payload.vault_id !== vault.vault_id || payload.rp_id !== vault.rp_id) throw fail("payload-mismatch");`, ``],
  ["an altered outer version raises no warning", "src/vault.js",
    `if (payload.generation !== vault.generation || payload.updated !== vault.updated) warnings.push("header-version-altered");`, ``],
  ["a warned copy can be rewritten", "src/vault.js", `if (opened.warnings.length > 0) {`, `if (false) {`],
  ["the same key may be named twice", "src/vault.js",
    `if (unlocked[0].label === unlocked[1].label) throw fail("same-key");`, ``],
  ["a byte order mark is stripped", "src/vault.js",
    `text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);`,
    `text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);`],
  ["a stanza with extra arguments is accepted", "src/fido2prf.js", ` || ours[0].args.length !== 2) return null;`, `) return null;`],
  ["PRF outputs are used singly", "src/fido2prf.js", `const ikm = concat(first, second);`, `const ikm = concat(first, first);`],
];

let failed = 0;
for (const [name, file, find, replace] of mutations) {
  const dir = mkdtempSync(join(tmpdir(), "goldeneye-mutant-"));
  try {
    for (const d of ["src", "tests", "test-vectors", "tools"]) cpSync(join(root, d), join(dir, d), { recursive: true });
    cpSync(join(root, "package.json"), join(dir, "package.json"));
    symlinkSync(join(root, "node_modules"), join(dir, "node_modules"), "dir");
    const source = readFileSync(join(dir, file), "utf8");
    if (source.split(find).length !== 2) {
      console.log(`STALE   ${name}: the text to mutate was not found exactly once in ${file}`);
      failed++;
      continue;
    }
    writeFileSync(join(dir, file), source.replace(find, replace));
    const run = spawnSync("sh", ["-c", "node --test tests/unit/*.test.mjs"], { cwd: dir, encoding: "utf8" });
    if (run.status === 0) {
      console.log(`SURVIVED ${name}: every unit test still passes without this check`);
      failed++;
    } else {
      console.log(`caught  ${name}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
console.log(failed === 0 ? `All ${mutations.length} mutations were caught.` : `${failed} of ${mutations.length} mutations were NOT caught.`);
process.exit(failed === 0 ? 0 : 1);
