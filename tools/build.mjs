// Builds dist/goldeneye.html: one self-contained file, no external resources.
//
// The build is deterministic: the same commit and the same pinned dependencies
// (package-lock.json) give the same bytes on any machine. Nothing that varies
// (time, paths, host) goes into the output. CI builds twice and compares.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../", import.meta.url);
const read = (p) => readFileSync(new URL(p, root), "utf8");
const pkg = JSON.parse(read("package.json"));

const bundled = await build({
  entryPoints: [fileURLToPath(new URL("src/app.js", root))],
  absWorkingDir: fileURLToPath(root),
  bundle: true,
  format: "iife",
  platform: "browser",
  target: ["es2022"],
  charset: "ascii",
  minify: false, // the shipped page should be readable by a reviewer
  legalComments: "inline",
  write: false,
  logLevel: "warning",
});
const script = bundled.outputFiles[0].text;
const style = read("src/style.css");
for (const [name, text] of [["script", script], ["style", style]]) {
  if (/<\/(script|style)/i.test(text) || text.includes("<!--")) throw new Error(`${name} contains a sequence that would end its HTML element`);
}

const sri = (text) => "'sha256-" + createHash("sha256").update(text, "utf8").digest("base64") + "'";
const csp = [
  "default-src 'none'",
  `script-src ${sri(script)}`,
  `style-src ${sri(style)}`,
  "connect-src 'none'",
  "img-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join("; ");

const parts = { __CSP__: csp, __STYLE__: style, __SCRIPT__: script, __VERSION__: pkg.version };
const html = read("src/page.html").replace(/__(CSP|STYLE|SCRIPT|VERSION)__/g, (m) => parts[m]);

mkdirSync(new URL("dist/", root), { recursive: true });
writeFileSync(new URL("dist/goldeneye.html", root), html);
writeFileSync(new URL("dist/csp.txt", root), csp + "; frame-ancestors 'none'\n");
const digest = createHash("sha256").update(html, "utf8").digest("hex");
writeFileSync(new URL("dist/goldeneye.html.sha256", root), `${digest}  goldeneye.html\n`);
console.log(`dist/goldeneye.html  ${html.length} bytes  sha256 ${digest}`);
