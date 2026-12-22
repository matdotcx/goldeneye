// Every failure a person can meet is a GoldeneyeError with a stable code and a
// message written for someone who is not technical. Tests assert on the code.

export class GoldeneyeError extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.name = "GoldeneyeError";
    this.code = code;
  }
}

export const MESSAGES = {
  "not-a-vault":
    "This is not a Goldeneye vault file, or the file is damaged or incomplete. Try another copy of the file.",
  "unsupported-version":
    "This vault file was written by a different version of Goldeneye and this page cannot read it. Use the copy of the page that was kept with the file.",
  "malformed-vault":
    "This vault file is damaged or has been altered, and cannot be used. Try another copy of the file.",
  "too-large": "This file is too large to be a Goldeneye vault file.",
  "same-key":
    "The same key was used twice. Two different keys are needed.",
  "wrong-key":
    "That key did not unlock its part of the vault. Check that the name you chose matches the key you inserted. If it does, this copy of the file may be damaged: try another copy.",
  "payload-failed":
    "Both keys worked, but the contents could not be decrypted. This copy of the file is damaged or has been altered. Try another copy of the file.",
  "payload-mismatch":
    "The contents were decrypted, but they do not belong to this vault file. The file has been altered.",
  "invalid-input": "That input is not valid.",
  "no-spare":
    "This vault has no room for another key. Create a new vault with all the keys you want to keep.",
  "wrong-origin":
    "This vault can only be opened by a page served from a different address.",
  "no-prf":
    "This key or this browser cannot supply the secret Goldeneye needs (the WebAuthn PRF extension). Try a different browser, or a different key.",
  "no-user-verification":
    "The key answered without checking its PIN. Goldeneye refuses to continue, because the secret would be the wrong one.",
  "already-enrolled":
    "This key is already enrolled in this vault. Each name needs a different physical key.",
  "cancelled":
    "The key was not used: the request was cancelled, timed out, or the wrong key was inserted.",
};

export function fail(code, options) {
  return new GoldeneyeError(code, MESSAGES[code] ?? code, options);
}
