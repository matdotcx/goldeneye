// Drives the built page in Chromium with virtual hardware keys (CDP WebAuthn
// domain). Each virtual key is a CTAP2.1 USB authenticator with PRF support
// and a PIN ("user verification"). A key is "inserted" when its presence
// simulation is on; only one is inserted at a time, as the page instructs.
//
// Limits of this model, found the hard way. A virtual key cannot be unplugged
// without losing its PRF secret, so idle keys stay connected with presence
// off, and Chromium then behaves unlike real hardware in two ways: a key that
// was asked for but not touched, or that failed user verification, is unusable
// afterwards; and after two successful uses, enrolling a different key that
// was already connected is refused. Tests therefore use a fresh session for
// refusal cases and plug a new key in only when it is first needed.
import { chromium } from "playwright";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";

const html = () => readFileSync(new URL("../../dist/goldeneye.html", import.meta.url));

export async function startServer() {
  const server = createServer((req, res) => {
    if (req.url !== "/") return res.writeHead(404).end();
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html());
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  return { server, port, url: `http://localhost:${port}/`, close: () => new Promise((r) => server.close(r)) };
}

export async function launch() {
  return chromium.launch();
}

export class Session {
  static async open(browser, url) {
    const s = new Session();
    s.context = await browser.newContext({ acceptDownloads: true });
    s.page = await s.context.newPage();
    s.requests = [];
    s.consoleErrors = [];
    s.page.on("request", (r) => s.requests.push(r.url()));
    s.page.on("console", (m) => m.type() === "error" && s.consoleErrors.push(m.text()));
    s.page.on("pageerror", (e) => s.consoleErrors.push(String(e)));
    s.cdp = await s.context.newCDPSession(s.page);
    await s.cdp.send("WebAuthn.enable");
    s.keys = [];
    await s.page.goto(url);
    return s;
  }

  async addKey() {
    const { authenticatorId } = await this.cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", ctap2Version: "ctap2_1", transport: "usb",
        hasResidentKey: false, hasUserVerification: true, isUserVerified: true, hasPrf: true,
        automaticPresenceSimulation: false,
      },
    });
    this.keys.push(authenticatorId);
    return this.keys.length - 1;
  }

  // Insert exactly one key (or none, with -1).
  async insert(index) {
    for (const [i, id] of this.keys.entries()) {
      await this.cdp.send("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId: id, enabled: i === index });
    }
  }

  async setPinKnown(index, known) {
    await this.cdp.send("WebAuthn.setUserVerified", { authenticatorId: this.keys[index], isUserVerified: known });
  }

  visibleView() {
    return this.page.evaluate(() => [...document.querySelectorAll("main > section")].find((s) => !s.hidden)?.id);
  }

  async waitView(id) {
    await this.page.waitForFunction((v) => !document.getElementById(v).hidden, id, { timeout: 15000 });
  }

  status() {
    return this.page.evaluate(() => (document.getElementById("status").hidden ? "" : document.getElementById("status").textContent));
  }

  // Press Continue on the "insert the key" prompt, having inserted `index`.
  async useKey(index, titleIncludes) {
    await this.waitView("view-prompt");
    await this.page.waitForFunction(() => !document.getElementById("prompt-continue").disabled);
    if (titleIncludes) {
      const title = await this.page.textContent("#prompt-title");
      if (!title.includes(titleIncludes)) throw new Error(`prompt was "${title}", expected "${titleIncludes}"`);
    }
    await this.insert(index);
    await this.page.click("#prompt-continue");
  }

  async chooseFile(text, name = "goldeneye-vault.json") {
    await this.page.setInputFiles("#file", { name, mimeType: "application/json", buffer: Buffer.from(text) });
  }

  async pickKey(label) {
    await this.page.click(`#key-buttons button:text-is("${label}")`);
  }

  // Create a vault through the page. `keyIndexes[i]` is the virtual key used for labels[i].
  async create(labels, keyIndexes, text) {
    await this.page.click("#go-create");
    const rows = () => this.page.locator("#create-keys .key-row");
    while ((await rows().count()) < labels.length) await this.page.click("#create-add-key");
    while ((await rows().count()) > labels.length) await rows().last().locator("button").click();
    for (const [i, label] of labels.entries()) await rows().nth(i).locator("input").fill(label);
    await this.page.fill("#create-text", text);
    await this.page.click("#create-start");
    for (const [i, label] of labels.entries()) {
      await this.useKey(keyIndexes[i], `Enrol the key "${label}"`);
      await this.page.waitForFunction((l) => document.getElementById("prompt-title").textContent.includes(`Give "${l}"`), label);
      await this.useKey(keyIndexes[i], `Give "${label}"`);
      if (i < labels.length - 1) {
        await this.page.waitForFunction((l) => document.getElementById("prompt-title").textContent.includes(`Enrol the key "${l}"`), labels[i + 1]);
      }
    }
    return this.saveFile();
  }

  async saveFile() {
    await this.waitView("view-saved");
    const [download] = await Promise.all([this.page.waitForEvent("download"), this.page.click("#download")]);
    const text = readFileSync(await download.path(), "utf8");
    const shown = { name: await this.page.textContent("#saved-name"), hash: await this.page.textContent("#saved-hash"), suggested: download.suggestedFilename() };
    await this.page.click("#view-saved button.back");
    await this.waitView("view-home");
    return { text, ...shown };
  }

  // Open a vault with two (label, key index) pairs. Returns the text shown.
  async openVault(fileText, first, second) {
    await this.page.click("#go-open");
    await this.chooseFile(fileText);
    await this.pickKey(first[0]);
    await this.useKey(first[1], "First key");
    await this.page.waitForFunction(() => document.getElementById("pick-title").textContent.includes("second") && !document.getElementById("view-file").hidden);
    await this.pickKey(second[0]);
    await this.useKey(second[1], "Second key");
    await this.waitView("view-text");
    return this.page.textContent("#text");
  }

  async finish() {
    await this.page.click("#close");
    await this.waitView("view-home");
  }

  async close() {
    await this.context.close();
  }
}
