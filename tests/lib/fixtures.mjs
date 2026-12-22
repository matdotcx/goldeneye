import { createVault, serialiseVault } from "../../src/vault.js";
import { SoftKey, softAuthenticator } from "./softkey.mjs";

export const TEXT = "DUMMY master passphrase: correct horse battery staple\nDUMMY instructions: none of this is real.";
export const TODAY = "2026-12-21";

export async function makeVault(n, text = TEXT, seed = "key") {
  const keys = Array.from({ length: n }, (_, i) => new SoftKey(`${seed}-${i}`));
  const entries = keys.map((k, i) => ({ label: `Key ${String.fromCharCode(65 + i)}`, identity: k.identity }));
  const created = await createVault({ keys: entries, text, rpId: "localhost", today: TODAY, evalPrf: softAuthenticator(keys) });
  return { keys, entries, created, file: serialiseVault(created.vault) };
}

export const code = (...codes) => (e) => e.name === "GoldeneyeError" && codes.includes(e.code);
