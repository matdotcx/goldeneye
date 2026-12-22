// The page. Presentation and flow only: all cryptography is in vault.js and
// all hardware access in webauthn.js. Text is only ever placed in the document
// with textContent; no markup is built from strings.

import {
  parseVaultBytes, serialiseVault, createVault, unlockShare, openWithShares, checkKey, updateVault, addKey,
  isValidLabel, TOTAL_SHARES, THRESHOLD, MAX_FILE_BYTES,
} from "./vault.js";
import { enrol, evalPrf, environmentProblem, currentRpId } from "./webauthn.js";
import { GoldeneyeError, fail } from "./errors.js";
import { toHex, utf8, wipe } from "./bytes.js";

const $ = (id) => document.getElementById(id);
const views = [...document.querySelectorAll("main > section")];

const state = { mode: null, vault: null, unlocked: [], opened: null, downloadUrl: null, unsaved: false };

// ------------------------------------------------------------------ helpers

function show(id) {
  for (const v of views) v.hidden = v.id !== id;
  const heading = $(id).querySelector("h2");
  if (heading) {
    heading.tabIndex = -1;
    heading.focus();
  }
  window.scrollTo(0, 0);
}

function setStatus(message, ok = false) {
  const el = $("status");
  el.textContent = message ?? "";
  el.hidden = !message;
  el.classList.toggle("ok", ok);
}

class Cancelled extends Error {}

function report(e) {
  if (e instanceof Cancelled) return setStatus(null);
  if (e instanceof GoldeneyeError) return setStatus(e.message);
  console.error(e);
  setStatus("Something unexpected went wrong, and nothing was changed. Try again, or try another copy of the file.");
}

function today() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function forgetOpened() {
  if (state.opened) wipe(state.opened.secret);
  for (const u of state.unlocked) wipe(u.share);
  state.opened = null;
  state.unlocked = [];
  $("text").textContent = "";
  $("edit-text").value = "";
}

function forgetDownload() {
  if (state.downloadUrl) URL.revokeObjectURL(state.downloadUrl);
  state.downloadUrl = null;
  state.unsaved = false;
  $("download").removeAttribute("href");
}

function home() {
  forgetOpened();
  forgetDownload();
  state.mode = null;
  state.vault = null;
  $("file").value = "";
  $("summary").hidden = true;
  $("create-text").value = "";
  $("rekey-note").hidden = true;
  setStatus(null);
  show("view-home");
}

// Ask the person to get a key ready, and wait for them to press Continue. The
// press is also the user gesture that browsers want before a WebAuthn request.
function askForKey(title, instruction) {
  $("prompt-title").textContent = title;
  $("prompt-insert").textContent = instruction;
  $("prompt-waiting").hidden = true;
  $("prompt-continue").disabled = false;
  $("prompt-cancel").disabled = false;
  show("view-prompt");
  $("prompt-continue").focus();
  return new Promise((resolve, reject) => {
    $("prompt-continue").onclick = () => {
      $("prompt-continue").disabled = true;
      $("prompt-cancel").disabled = true;
      $("prompt-waiting").hidden = false;
      setStatus(null);
      resolve();
    };
    $("prompt-cancel").onclick = () => reject(new Cancelled());
  });
}

const insertText = (label) => `Insert the key named "${label}".`;

function labelOf(vault, identity) {
  return vault.keys.find((k) => k.identity === identity)?.label ?? "this key";
}

// ------------------------------------------------------------ open and check

function startWithFile(mode) {
  state.mode = mode;
  $("file-title").textContent = mode === "open" ? "Open a vault: choose the vault file" : "Check a key: choose the vault file";
  $("summary").hidden = true;
  $("file").value = "";
  show("view-file");
}

async function fileChosen() {
  const file = $("file").files[0];
  $("summary").hidden = true;
  setStatus(null);
  forgetOpened();
  if (!file) return;
  try {
    if (file.size > MAX_FILE_BYTES) throw fail("too-large");
    state.vault = parseVaultBytes(new Uint8Array(await file.arrayBuffer()));
  } catch (e) {
    state.vault = null;
    return report(e);
  }
  showSummary();
}

function showSummary() {
  const v = state.vault;
  $("sum-keys").textContent = `${v.keys.map((k) => k.label).join(", ")} (any ${THRESHOLD} of these ${v.keys.length} open it)`;
  $("sum-version").textContent = `${v.generation}, last changed ${v.updated} (confirmed only once the vault is open)`;
  const wrongOrigin = v.rp_id !== currentRpId();
  $("origin-problem").hidden = !wrongOrigin;
  $("origin-problem").textContent = wrongOrigin
    ? `This vault can only be used by a Goldeneye page at an address on "${v.rp_id}". This page is at "${currentRpId()}".`
    : "";
  $("key-picker").hidden = wrongOrigin;
  const done = state.unlocked.map((u) => u.label);
  if (state.mode === "check") {
    $("pick-title").textContent = "Which key do you want to check?";
    $("pick-help").textContent = "Choose the name written on the key.";
  } else if (done.length === 0) {
    $("pick-title").textContent = "Which key will you use first?";
    $("pick-help").textContent = "Choose the name written on the key. You will need two different keys.";
  } else {
    $("pick-title").textContent = "Which key will you use second?";
    $("pick-help").textContent = `"${done[0]}" has unlocked its part. Now choose a different key.`;
  }
  const box = $("key-buttons");
  box.replaceChildren();
  for (const k of v.keys) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = k.label;
    if (done.includes(k.label)) {
      b.disabled = true;
      b.classList.add("done");
    }
    b.addEventListener("click", () => keyChosen(k.label));
    box.append(b);
  }
  $("summary").hidden = false;
  show("view-file");
}

async function keyChosen(label) {
  const v = state.vault;
  try {
    if (state.mode === "check") {
      await askForKey(`Check the key "${label}"`, insertText(label));
      await checkKey(v, label, evalPrf);
      $("checked-text").textContent =
        `The key "${label}", its PIN and this copy of the vault file work together. ` +
        `The outside of this copy is marked version ${v.generation}, last changed ${v.updated}. ` +
        "That mark is not protected and does not prove this is the latest copy: only opening the vault with two keys confirms its version.";
      return show("view-checked");
    }
    const which = state.unlocked.length === 0 ? "First key" : "Second key";
    await askForKey(`${which}: "${label}"`, insertText(label));
    state.unlocked.push(await unlockShare(v, label, evalPrf));
    if (state.unlocked.length < THRESHOLD) {
      setStatus(`"${label}" has unlocked its part. One more key is needed.`, true);
      return showSummary();
    }
    const unlocked = state.unlocked;
    state.unlocked = [];
    state.opened = await openWithShares(v, unlocked);
    showText();
  } catch (e) {
    showSummary();
    report(e);
  }
}

function showText() {
  const { payload, warnings } = state.opened;
  $("text").textContent = payload.text;
  $("text-version").textContent = `${payload.generation}, last changed ${payload.updated}`;
  $("text-keys").textContent = payload.keys.map((k) => k.label).join(", ");
  const outer = state.opened.vault;
  const notes = [];
  if (warnings.includes("header-version-altered")) {
    notes.push(
      `This may be an out-of-date copy. The outside of the file says version ${outer.generation} (${outer.updated}), ` +
        `but the contents are version ${payload.generation} (${payload.updated}). The text below was written by two keyholders, ` +
        "but it may have been replaced since. Compare the version with the printed guide, and try every other copy of the file.",
    );
  }
  if (warnings.includes("header-keys-altered")) {
    notes.push("The list of keys on the outside of this copy was altered after it was written. The list shown here is the authentic one.");
  }
  if (notes.length > 0) notes.push("This copy cannot be changed. If you need to change it, copy the text and create a new vault.");
  $("text-warning").textContent = notes.join(" ");
  $("text-warning").hidden = warnings.length === 0;
  $("owner-tools").hidden = warnings.length !== 0;
  $("owner-tools").open = false;
  setStatus(null);
  show("view-text");
}

async function copyText() {
  try {
    await navigator.clipboard.writeText(state.opened.payload.text);
    setStatus("Copied. Remember that the clipboard keeps it until you copy something else.", true);
  } catch {
    const range = document.createRange();
    range.selectNodeContents($("text"));
    const sel = getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    setStatus("The text is selected. Copy it with the keyboard.", true);
  }
}

// ------------------------------------------------------------------- saving

async function offerFile(result, title) {
  const text = serialiseVault(result.vault);
  const bytes = utf8(text);
  const hash = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
  const name = `goldeneye-vault-${result.vault.vault_id.slice(0, 8)}-v${result.vault.generation}.json`;
  forgetDownload();
  state.downloadUrl = URL.createObjectURL(new Blob([bytes], { type: "application/json" }));
  state.unsaved = true;
  const a = $("download");
  a.href = state.downloadUrl;
  a.download = name;
  a.onclick = () => {
    state.unsaved = false; // returning nothing: a false return would cancel the download
  };
  $("saved-title").textContent = title;
  $("saved-name").textContent = name;
  $("saved-version").textContent = `${result.vault.generation}, ${result.vault.updated}`;
  $("saved-hash").textContent = hash;
  forgetOpened();
  $("create-text").value = "";
  wipe(result.secret);
  setStatus(null);
  show("view-saved");
}

// ---------------------------------------------------------- owner operations

async function saveEdit() {
  try {
    const result = await updateVault(state.opened, { text: $("edit-text").value, today: today() });
    await offerFile(result, "The changed vault file is ready");
  } catch (e) {
    report(e);
  }
}

async function addNewKey() {
  const label = $("add-label").value.trim().normalize("NFC");
  const opened = state.opened;
  try {
    if (!isValidLabel(label)) {
      throw new GoldeneyeError("invalid-input", "Give the key a short, simple name: letters, digits and spaces.");
    }
    await askForKey(`Enrol the new key "${label}"`, insertText(label));
    const identity = await enrol(label, opened.payload.rp_id, opened.payload.keys.map((k) => k.identity));
    const result = await addKey(opened, {
      label, identity, today: today(),
      evalPrf: async (id, inputs) => {
        await askForKey(`Give "${label}" its part of the vault`, `Leave the key named "${label}" in.`);
        return evalPrf(id, inputs);
      },
    });
    await offerFile(result, "The vault file with the new key is ready");
  } catch (e) {
    show("view-add");
    report(e);
  }
}

function keyRow(value) {
  const row = document.createElement("div");
  row.className = "key-row";
  const input = document.createElement("input");
  input.type = "text";
  input.maxLength = 40;
  input.autocomplete = "off";
  input.value = value;
  input.setAttribute("aria-label", "Key name");
  const remove = document.createElement("button");
  remove.type = "button";
  remove.textContent = "Remove";
  remove.addEventListener("click", () => {
    if ($("create-keys").children.length > THRESHOLD) row.remove();
  });
  row.append(input, remove);
  return row;
}

function startCreate(text = "", rekey = false) {
  state.mode = "create";
  const box = $("create-keys");
  box.replaceChildren(keyRow("Key A"), keyRow("Key B"), keyRow("Key C"));
  $("create-text").value = text;
  $("rekey-note").hidden = !rekey;
  const ua = navigator.userAgent;
  const safari = /Safari\//.test(ua) && !/Chrom(e|ium)\/|Edg\/|Firefox\//.test(ua);
  $("create-browser-note").hidden = !safari;
  $("create-browser-note").textContent = safari
    ? "Do not create a vault in Safari. Its handling of hardware-key secrets has been unreliable, and a vault made here might open nowhere else. Use Chrome, Edge or Firefox."
    : "";
  show("view-create");
}

async function runCreate() {
  const labels = [...$("create-keys").querySelectorAll("input")].map((i) => i.value.trim().normalize("NFC"));
  const rpId = currentRpId();
  const names = new Map();
  try {
    const result = await createVault({
      keys: labels.map((label) => ({ label })),
      text: $("create-text").value,
      rpId,
      today: today(),
      enrol: async (label, existing) => {
        await askForKey(`Enrol the key "${label}"`, insertText(label));
        const identity = await enrol(label, rpId, existing);
        names.set(identity, label);
        return identity;
      },
      evalPrf: async (identity, inputs) => {
        const label = names.get(identity);
        await askForKey(`Give "${label}" its part of the vault`, `Leave the key named "${label}" in.`);
        return evalPrf(identity, inputs);
      },
    });
    await offerFile(result, "The new vault file is ready");
  } catch (e) {
    show("view-create");
    report(e);
  }
}

// ---------------------------------------------------------------- wiring up

function init() {
  const problem = environmentProblem();
  if (problem) {
    $("problem-text").textContent =
      problem === "opened-as-file"
        ? "It was opened directly as a file. Browsers do not let a page opened that way use hardware keys."
        : "This browser, or this address, does not allow a page to use hardware keys.";
    return show("view-problem");
  }
  $("go-open").addEventListener("click", () => startWithFile("open"));
  $("go-check").addEventListener("click", () => startWithFile("check"));
  $("go-create").addEventListener("click", () => startCreate());
  $("file").addEventListener("change", fileChosen);
  for (const b of document.querySelectorAll("button.back")) b.addEventListener("click", home);
  $("copy").addEventListener("click", copyText);
  $("close").addEventListener("click", home);
  $("go-edit").addEventListener("click", () => {
    $("edit-text").value = state.opened.payload.text;
    setStatus(null);
    show("view-edit");
  });
  $("edit-save").addEventListener("click", saveEdit);
  $("edit-cancel").addEventListener("click", showText);
  $("go-add").addEventListener("click", () => {
    $("add-label").value = "";
    setStatus(null);
    show("view-add");
  });
  $("add-start").addEventListener("click", addNewKey);
  $("add-cancel").addEventListener("click", showText);
  $("go-rekey").addEventListener("click", () => {
    const text = state.opened.payload.text;
    forgetOpened();
    startCreate(text, true);
  });
  $("create-add-key").addEventListener("click", () => {
    const box = $("create-keys");
    if (box.children.length < TOTAL_SHARES) box.append(keyRow(`Key ${String.fromCharCode(65 + box.children.length)}`));
  });
  $("create-start").addEventListener("click", runCreate);
  window.addEventListener("beforeunload", (e) => {
    if (state.unsaved) e.preventDefault();
  });
  window.addEventListener("pagehide", () => {
    forgetOpened();
    forgetDownload();
  });
  show("view-home");
}

init();
