// End to end: the built page in a real browser with virtual hardware keys.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseVault } from "../../src/vault.js";
import { launch, startServer, Session } from "../lib/browser.mjs";

const TEXT = "DUMMY master passphrase: correct horse battery staple\nDUMMY line two <b>not markup</b> & \"quotes\"";
const LABELS = ["Key A", "Key B", "Key C"];
let browser, site, s, vaultFile;

before(async () => {
  browser = await launch();
  site = await startServer();
  s = await Session.open(browser, site.url);
  for (let i = 0; i < 3; i++) await s.addKey();
  vaultFile = (await s.create(LABELS, [0, 1, 2], TEXT)).text;
});

after(async () => {
  await s?.close();
  await browser?.close();
  await site?.close();
});

test("creating a vault writes a valid file and names it sensibly", async () => {
  const t = await Session.open(browser, site.url);
  for (let i = 0; i < 2; i++) await t.addKey();
  const saved = await t.create(["North", "South"], [0, 1], "DUMMY two-key vault");
  const vault = parseVault(saved.text);
  assert.equal(vault.rp_id, "localhost");
  assert.equal(vault.generation, 1);
  assert.deepEqual(vault.keys.map((k) => k.label), ["North", "South"]);
  assert.match(saved.suggested, /^goldeneye-vault-[0-9a-f]{8}-v1\.json$/);
  assert.equal(saved.name, saved.suggested);
  assert.equal(saved.hash, createHash("sha256").update(saved.text).digest("hex"));
  assert.ok(!saved.text.includes("DUMMY two-key vault"), "the text is not in the file in the clear");
  await t.close();
});

test("every ordered pair of three keys opens the vault", async () => {
  for (let i = 0; i < 3; i++) {
    for (let j = 0; j < 3; j++) {
      if (i === j) continue;
      const shown = await s.openVault(vaultFile, [LABELS[i], i], [LABELS[j], j]);
      assert.equal(shown, TEXT, `${LABELS[i]} then ${LABELS[j]}`);
      assert.equal(await s.page.textContent("#text-keys"), LABELS.join(", "));
      await s.finish();
      assert.equal(await s.page.textContent("#text"), "", "the text is cleared on finishing");
    }
  }
});

test("text is shown as text, never as markup", async () => {
  await s.openVault(vaultFile, ["Key A", 0], ["Key B", 1]);
  assert.equal(await s.page.locator("#text b").count(), 0);
  await s.finish();
});

test("one key cannot open the vault", async () => {
  // Own session and vault: Chromium's virtual keys stay "plugged in" even when
  // idle, and one that was asked for but not touched is left unusable afterwards.
  const t = await Session.open(browser, site.url);
  for (let i = 0; i < 2; i++) await t.addKey();
  const file = (await t.create(["Key A", "Key B"], [0, 1], TEXT)).text;
  await t.page.click("#go-open");
  await t.chooseFile(file);
  await t.pickKey("Key A");
  await t.useKey(0, "First key");
  await t.page.waitForFunction(() => document.getElementById("pick-title").textContent.includes("second") && !document.getElementById("view-file").hidden);
  // The key just used cannot be chosen again.
  assert.equal(await t.page.locator('#key-buttons button:text-is("Key A")').isDisabled(), true);
  // Asked for Key B while touching only Key A: refused, and nothing is shown.
  await t.pickKey("Key B");
  await t.useKey(0, "Second key");
  await t.page.waitForFunction(() => !document.getElementById("status").hidden && !document.getElementById("view-file").hidden);
  assert.match(await t.status(), /cancelled, timed out, or the wrong key/);
  assert.equal(await t.page.textContent("#text"), "");
  assert.equal(await t.page.isHidden("#view-text"), true);
  await t.close();
});

test("a key whose PIN check fails is refused by the browser, and nothing opens", async () => {
  // This shows the browser refusing. The page's own check of the user-verification flag
  // cannot be reached with a virtual key; it is tested in tests/unit/webauthn.test.mjs.
  // Own session, for the same reason as above.
  const t = await Session.open(browser, site.url);
  for (let i = 0; i < 2; i++) await t.addKey();
  const file = (await t.create(["Key A", "Key B"], [0, 1], TEXT)).text;
  await t.setPinKnown(0, false);
  await t.page.click("#go-open");
  await t.chooseFile(file);
  await t.pickKey("Key A");
  await t.useKey(0, "First key");
  await t.page.waitForFunction(() => !document.getElementById("status").hidden);
  assert.match(await t.status(), /cancelled, timed out, or the wrong key/);
  assert.equal(await t.visibleView(), "view-file");
  assert.equal(await t.page.textContent("#text"), "");
  // Nor can such a key be enrolled.
  await t.page.click("#view-file button.back");
  await t.addKey();
  await t.setPinKnown(2, false);
  await t.page.click("#go-create");
  await t.page.fill("#create-text", "DUMMY");
  await t.page.click("#create-start");
  await t.useKey(2, 'Enrol the key "Key A"');
  await t.page.waitForFunction(() => !document.getElementById("status").hidden);
  assert.equal(await t.visibleView(), "view-create");
  await t.close();
});

test("check a key: proves one key works, reveals nothing", async () => {
  await s.page.click("#go-check");
  await s.chooseFile(vaultFile);
  await s.pickKey("Key C");
  await s.useKey(2, 'Check the key "Key C"');
  await s.waitView("view-checked");
  assert.match(await s.page.textContent("#checked-text"), /"Key C", its PIN and this copy of the vault file work together/);
  assert.equal(await s.page.textContent("#text"), "");
  await s.page.click("#view-checked button.back");
});

test("the same physical key cannot be enrolled under two names", async () => {
  const t = await Session.open(browser, site.url);
  await t.addKey();
  await t.page.click("#go-create");
  await t.page.fill("#create-text", "DUMMY");
  await t.page.click("#create-start");
  await t.useKey(0, 'Enrol the key "Key A"');
  await t.page.waitForFunction(() => document.getElementById("prompt-title").textContent.includes("Give"));
  await t.useKey(0, 'Give "Key A"');
  await t.page.waitForFunction(() => document.getElementById("prompt-title").textContent.includes('Enrol the key "Key B"'));
  await t.useKey(0, 'Enrol the key "Key B"');
  await t.page.waitForFunction(() => !document.getElementById("status").hidden);
  assert.match(await t.status(), /already enrolled/);
  assert.equal(await t.visibleView(), "view-create");
  await t.close();
});

test("change the text with two keys; the absent key still opens the new file", async () => {
  await s.openVault(vaultFile, ["Key A", 0], ["Key B", 1]);
  await s.page.click("#owner-tools summary");
  await s.page.click("#go-edit");
  assert.equal(await s.page.inputValue("#edit-text"), TEXT);
  await s.page.fill("#edit-text", "DUMMY changed text");
  await s.page.click("#edit-save");
  const saved = await s.saveFile();
  const v2 = parseVault(saved.text);
  assert.equal(v2.generation, 2);
  assert.match(saved.suggested, /-v2\.json$/);
  assert.equal(await s.openVault(saved.text, ["Key C", 2], ["Key A", 0]), "DUMMY changed text");
  assert.match(await s.page.textContent("#text-version"), /^2, last changed/);
  await s.finish();
  // The old file still opens with the old text: revocation and updates do not reach old copies.
  assert.equal(await s.openVault(vaultFile, ["Key C", 2], ["Key B", 1]), TEXT);
  await s.finish();
  // The old contents placed under the new file's description: it opens, because the old
  // contents are genuine, but the page says plainly that this may be an out-of-date copy,
  // shows the true version, and will not let the copy be changed.
  const rolled = JSON.stringify({ ...v2, payload: parseVault(vaultFile).payload }, null, 2) + "\n";
  assert.equal(await s.openVault(rolled, ["Key A", 0], ["Key C", 2]), TEXT);
  const warning = await s.page.textContent("#text-warning");
  assert.equal(await s.page.isVisible("#text-warning"), true);
  assert.match(warning, /may be an out-of-date copy/);
  assert.match(warning, /says version 2 .*contents are version 1/);
  assert.doesNotMatch(warning, /genuine/);
  assert.match(await s.page.textContent("#text-version"), /^1, last changed/);
  assert.equal(await s.page.isHidden("#owner-tools"), true);
  await s.finish();
});

test("add a fourth key with two existing keys", async () => {
  // Own session: see the note on virtual keys in tests/lib/browser.mjs.
  const t = await Session.open(browser, site.url);
  for (let i = 0; i < 3; i++) await t.addKey();
  const file = (await t.create(LABELS, [0, 1, 2], TEXT)).text;
  await t.openVault(file, ["Key A", 0], ["Key B", 1]);
  await t.page.click("#owner-tools summary");
  await t.page.click("#go-add");
  await t.page.fill("#add-label", "Key D");
  await t.addKey(); // the new key is plugged in only now
  await t.page.click("#add-start");
  await t.useKey(3, 'Enrol the new key "Key D"');
  await t.page.waitForFunction(() => document.getElementById("prompt-title").textContent.includes("Give"));
  await t.useKey(3, 'Give "Key D"');
  const saved = await t.saveFile();
  const v = parseVault(saved.text);
  assert.deepEqual(v.keys.map((k) => k.label), [...LABELS, "Key D"]);
  assert.equal(v.generation, 2);
  // The new key opens the vault with an existing one. (That it also opens with
  // Key C, which was absent for the addition, is shown in tests/unit/vault.test.mjs;
  // Chromium's virtual Key C is unusable after idling through an enrolment.)
  assert.equal(await t.openVault(saved.text, ["Key D", 3], ["Key A", 0]), TEXT);
  assert.equal(await t.page.textContent("#text-keys"), "Key A, Key B, Key C, Key D");
  await t.finish();
  await t.close();
  // The independent Python tool accepts the file the browser wrote.
  const dir = mkdtempSync(join(tmpdir(), "goldeneye-e2e-"));
  writeFileSync(join(dir, "vault.json"), saved.text);
  const out = execFileSync("python3", [fileURLToPath(new URL("../../recovery/goldeneye_recover.py", import.meta.url)), "info", join(dir, "vault.json")], { encoding: "utf8" });
  assert.match(out, /Key D/);
});

test("damaged and foreign files are refused in plain language", async () => {
  const cases = [
    ["not a vault", /not a Goldeneye vault file/],
    [vaultFile.slice(0, 20), /not a Goldeneye vault file/],
    [vaultFile.slice(0, 900), /damaged or has been altered/],
    ["\uFEFF" + vaultFile, /not a Goldeneye vault file/],
    [vaultFile.replace(/\n/g, "\r\n"), /not a Goldeneye vault file/],
    [JSON.stringify(JSON.parse(vaultFile)), /not a Goldeneye vault file/],
    [vaultFile.replace('"threshold": 2,', '"threshold": 3,\n  "threshold": 2,'), /damaged or has been altered/],
    [vaultFile.replace('"version": 1', '"version": 2'), /different version of Goldeneye/],
    [vaultFile.replace('"threshold": 2', '"threshold": 1'), /damaged or has been altered/],
  ];
  await s.page.click("#go-open");
  for (const [text, expected] of cases) {
    await s.chooseFile(text);
    await s.page.waitForFunction(() => !document.getElementById("status").hidden);
    assert.match(await s.status(), expected);
    assert.equal(await s.page.isHidden("#summary"), true);
  }
  // A flipped character inside the payload: both keys work, then a clear refusal.
  const v = JSON.parse(vaultFile);
  v.payload[3] = (v.payload[3][0] === "A" ? "B" : "A") + v.payload[3].slice(1);
  await s.chooseFile(JSON.stringify(v, null, 2) + "\n");
  await s.pickKey("Key A");
  await s.useKey(0);
  await s.page.waitForFunction(() => document.getElementById("pick-title").textContent.includes("second") && !document.getElementById("view-file").hidden);
  await s.pickKey("Key B");
  await s.useKey(1);
  await s.page.waitForFunction(() => /could not be decrypted/.test(document.getElementById("status").textContent));
  assert.equal(await s.page.textContent("#text"), "");
  await s.page.click("#view-file button.back");
});

test("a vault made for another address is refused with an explanation", async () => {
  const other = await Session.open(browser, site.url.replace("localhost", "127.0.0.1"));
  await other.page.click("#go-open");
  await other.chooseFile(vaultFile);
  await other.page.waitForSelector("#origin-problem:not([hidden])");
  assert.match(await other.page.textContent("#origin-problem"), /address on "localhost"\. This page is at "127\.0\.0\.1"/);
  assert.equal(await other.page.isHidden("#key-picker"), true);
  await other.close();
});

test("opened as a file, the page explains that it cannot work", async () => {
  const t = await Session.open(browser, new URL("../../dist/goldeneye.html", import.meta.url).href);
  assert.equal(await t.visibleView(), "view-problem");
  await t.close();
});

test("the page is inert: no requests, no storage, strict CSP, no errors", async () => {
  // `s` has by now created, opened, changed and extended vaults.
  const own = new URL(site.url).origin + "/";
  assert.deepEqual([...new Set(s.requests.filter((u) => !u.startsWith("blob:")))], [own], "the only request is the page itself");
  const storage = await s.page.evaluate(async () => ({
    local: localStorage.length, session: sessionStorage.length, cookies: document.cookie,
    databases: (await indexedDB.databases()).length, caches: (await caches.keys()).length,
    workers: (await navigator.serviceWorker.getRegistrations()).length,
  }));
  assert.deepEqual(storage, { local: 0, session: 0, cookies: "", databases: 0, caches: 0, workers: 0 });
  assert.deepEqual(s.consoleErrors, []);
  const html = readFileSync(new URL("../../dist/goldeneye.html", import.meta.url), "utf8");
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  assert.match(csp, /^default-src 'none'; script-src 'sha256-[A-Za-z0-9+/=]+'; style-src 'sha256-[A-Za-z0-9+/=]+'; connect-src 'none'; img-src 'none'; form-action 'none'; base-uri 'none'/);
  assert.ok(!/unsafe-inline|unsafe-eval|https?:/.test(csp));
  assert.ok(!/<(link|img|iframe|script src|form)\b/i.test(html), "no external resources or forms");
  // The CSP is live: a network request and an injected script are both blocked.
  const blocked = await s.page.evaluate(async () => {
    let fetched = "blocked";
    try { await fetch("/"); fetched = "allowed"; } catch {}
    try {
      const el = document.createElement("script");
      el.textContent = "window.__injected = true";
      document.head.append(el);
    } catch {}
    let html = "blocked";
    try { document.body.insertAdjacentHTML("beforeend", "<i></i>"); html = "allowed"; } catch {}
    return { fetched, injected: window.__injected === true, html };
  });
  assert.deepEqual(blocked, { fetched: "blocked", injected: false, html: "blocked" });
});

test("the printed recovery guide fits on two A4 pages", async () => {
  const page = await browser.newPage();
  await page.goto(new URL("../../docs/guide/recovery-guide.html", import.meta.url).href);
  const pdf = await page.pdf({ format: "A4", preferCSSPageSize: true });
  const pages = (pdf.toString("latin1").match(/\/Type\s*\/Page[^s]/g) || []).length;
  assert.equal(pages, 2);
  await page.close();
});
