// Minimal reader for the header of a binary age file, for tests that need to
// look at stanzas directly.
import { armor } from "age-encryption";
import { base64nopad } from "@scure/base";

export function readAge(lines) {
  const bytes = armor.decode(lines.join("\n") + "\n");
  const text = new TextDecoder("latin1").decode(bytes);
  const end = text.indexOf("\n--- ");
  const headerLines = text.slice(0, end).split("\n");
  if (headerLines[0] !== "age-encryption.org/v1") throw new Error("not an age file");
  const stanzas = [];
  for (const line of headerLines.slice(1)) {
    if (line.startsWith("-> ")) stanzas.push({ args: line.slice(3).split(" "), body: "" });
    else stanzas[stanzas.length - 1].body += line;
  }
  for (const s of stanzas) s.body = base64nopad.decode(s.body);
  const macEnd = text.indexOf("\n", end + 1);
  return { stanzas, payload: bytes.subarray(macEnd + 1) };
}
