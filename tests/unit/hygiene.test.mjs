// Static checks on the page's source: nothing that could send data anywhere,
// keep it, or turn text into markup.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";

const dir = new URL("../../src/", import.meta.url);
const sources = readdirSync(dir).map((f) => [f, readFileSync(new URL(f, dir), "utf8")]);

test("the page's source uses no network, storage or markup-injection APIs", () => {
  const banned = /\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|localStorage|sessionStorage|indexedDB|serviceWorker|innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|Function)\s*[.(=]|new\s+(Worker|SharedWorker|Image)\b|document\.cookie/;
  for (const [name, text] of sources) {
    if (!name.endsWith(".js")) continue;
    for (const [n, line] of text.split("\n").entries()) {
      if (line.trim().startsWith("//")) continue;
      assert.ok(!banned.test(line), `${name}:${n + 1}: ${line.trim()}`);
    }
  }
});

test("the page template loads nothing and submits nothing", () => {
  const html = sources.find(([n]) => n === "page.html")[1];
  assert.ok(!/<(link|img|iframe|object|embed|form|base|audio|video|source)\b/i.test(html));
  assert.ok(!/\b(src|action|formaction|srcset|ping)\s*=/i.test(html));
  assert.ok(!/\son[a-z]+\s*=/i.test(html), "no inline event handlers");
  assert.ok(!/https?:\/\/(?!localhost)/.test(html), "no external addresses");
  assert.ok(!/url\(/.test(sources.find(([n]) => n === "style.css")[1]), "the stylesheet loads nothing");
});

test("dependencies are pinned exactly", () => {
  const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
  for (const [name, range] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) {
    assert.match(range, /^\d+\.\d+\.\d+$/, name);
  }
  const lock = JSON.parse(readFileSync(new URL("../../package-lock.json", import.meta.url), "utf8"));
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === "") continue;
    assert.match(entry.integrity ?? "", /^sha512-/, path);
    assert.match(entry.resolved ?? "", /^https:\/\/registry\.npmjs\.org\//, path);
  }
});
