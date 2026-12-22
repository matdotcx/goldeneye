#!/usr/bin/env python3
"""Goldeneye recovery tool: open a Goldeneye vault without a browser.

This is an independent implementation of docs/FORMAT.md. It shares no code
with the Goldeneye page. It needs Python 3.10 or later and two packages:

    cryptography   (always)
    fido2          (only to talk to a hardware key)

It makes no network connections and writes nothing unless asked to.

    goldeneye_recover.py open    VAULT            open with two keys, print the text
    goldeneye_recover.py check   VAULT            prove one key, its PIN and the file work
    goldeneye_recover.py info    VAULT            describe the file; no key needed
    goldeneye_recover.py extract VAULT DIRECTORY  write the age files for use with standard tools
    goldeneye_recover.py combine VAULT SHARE SHARE   finish by hand from two decrypted shares
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import sys
from typing import Callable, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT = "goldeneye-vault"
PAYLOAD_FORMAT = "goldeneye-payload"
VERSION = 1
THRESHOLD = 2
TOTAL_SHARES = 8
SECRET_LEN = 32
SHARE_LEN = SECRET_LEN + 1
MAX_FILE_BYTES = 1024 * 1024
MAX_LABEL_CHARS = 40
SCRYPT_LOG_N = 10
ABOUT = (
    "This is a Goldeneye vault. It holds a small amount of encrypted text. Any two of the hardware keys named "
    "below, each with its PIN, can open it; one key alone cannot. It is opened with the Goldeneye page or the "
    "Goldeneye recovery tool kept with this file. The format is public: see docs/FORMAT.md in the Goldeneye source."
)
FIDO2PRF_LABEL = b"age-encryption.org/fido2prf"

MESSAGES = {
    "not-a-vault": "This is not a Goldeneye vault file, or the file is damaged or incomplete. Try another copy of the file.",
    "unsupported-version": "This vault file was written by a different version of Goldeneye and this tool cannot read it.",
    "malformed-vault": "This vault file is damaged or has been altered, and cannot be used. Try another copy of the file.",
    "too-large": "This file is too large to be a Goldeneye vault file.",
    "same-key": "The same key was used twice. Two different keys are needed.",
    "wrong-key": "That key did not unlock its part of the vault. Check that the name you chose matches the key you inserted. "
    "If it does, this copy of the file may be damaged: try another copy.",
    "payload-failed": "Both keys worked, but the contents could not be decrypted. This copy of the file is damaged or has been altered.",
    "payload-mismatch": "The contents were decrypted, but they do not belong to this vault file. The file has been altered.",
    "invalid-input": "That input is not valid.",
    "no-device": "Insert exactly one hardware key, the one whose name you chose, and remove any others.",
    "no-prf": "This key cannot supply the secret Goldeneye needs (the hmac-secret extension).",
    "no-user-verification": "The key answered without checking its PIN. Refusing to continue: the secret would be the wrong one.",
    "pin": "The PIN was not accepted.",
    "cancelled": "The key was not used: the request was cancelled, timed out, or the wrong key was inserted.",
    "not-this-key": "The key that is plugged in is not the key this step needs. Nothing was asked of it and no PIN "
    "attempt was used. Remove it and insert the key whose name you chose.",
}


class GoldeneyeError(Exception):
    def __init__(self, code: str, message: str | None = None):
        super().__init__(message or MESSAGES.get(code, code))
        self.code = code


# A PRF evaluator takes (identity string, first input, second input) and
# returns the two 32-byte outputs. Hardware supplies it in real use.
EvalPrf = Callable[[str, bytes, bytes], tuple[bytes, bytes]]


# ------------------------------------------------------------------ bech32


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_decode(text: str) -> tuple[str, bytes]:
    if text != text.upper() or len(text) > 4096 or not text.isascii():
        raise ValueError("invalid identity")
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text):
        raise ValueError("invalid identity")
    hrp, data = text[:pos], text[pos + 1 :]
    if any(c not in _BECH32 for c in data):
        raise ValueError("invalid identity")
    values = [_BECH32.index(c) for c in data]
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expanded + values) != 1:
        raise ValueError("invalid identity checksum")
    acc = bits = 0
    out = bytearray()
    for v in values[:-6]:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc & ((1 << bits) - 1)):
        raise ValueError("invalid identity padding")
    return hrp, bytes(out)


def _cbor_head(data: bytes, at: int, major: int) -> tuple[int, int]:
    if at >= len(data) or data[at] >> 5 != major:
        raise ValueError("unexpected identity field")
    info = data[at] & 0x1F
    if info < 24:
        return info, at + 1
    if info == 24 and at + 1 < len(data) and data[at + 1] >= 24:
        return data[at + 1], at + 2
    if info == 25 and at + 2 < len(data):
        n = int.from_bytes(data[at + 1 : at + 3], "big")
        if n >= 0x100:
            return n, at + 3
    raise ValueError("unsupported identity encoding")


def _cbor_blob(data: bytes, at: int, major: int) -> tuple[bytes, int]:
    n, at = _cbor_head(data, at, major)
    if at + n > len(data):
        raise ValueError("truncated identity")
    return data[at : at + n], at + n


def decode_identity(identity: str) -> dict:
    """Decode an AGE-PLUGIN-FIDO2PRF-1... string. It is not secret."""
    if not isinstance(identity, str):
        raise ValueError("invalid identity")
    hrp, data = _bech32_decode(identity)
    if hrp != "age-plugin-fido2prf-":
        raise ValueError("not a fido2prf identity")
    version, at = _cbor_head(data, 0, 0)
    if version != 1:
        raise ValueError("unsupported identity version")
    credential_id, at = _cbor_blob(data, at, 2)
    rp, at = _cbor_blob(data, at, 3)
    count, at = _cbor_head(data, at, 4)
    transports = []
    for _ in range(count):
        t, at = _cbor_blob(data, at, 3)
        transports.append(t.decode("utf-8"))
    if at != len(data) or not 16 <= len(credential_id) <= 1023:
        raise ValueError("invalid identity")
    return {"credential_id": credential_id, "rp_id": rp.decode("utf-8"), "transports": transports}


# --------------------------------------------------------------- validation


_ARMOR_BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----"
_ARMOR_END = "-----END AGE ENCRYPTED FILE-----"
# A fixed list of code point ranges (docs/FORMAT.md, section 3), not Unicode
# character classes, which change from one Unicode version to the next.
_LABEL_RE = re.compile(
    "[A-Za-z0-9 ._'()#\\-\u00C0-\u1FFF\u2C00-\u2FFF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFDFF\U00010000-\U0003FFFF]+"
)
_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _valid_label(label) -> bool:
    return (
        isinstance(label, str)
        and 1 <= len(label) <= MAX_LABEL_CHARS
        and not label.startswith(" ")
        and not label.endswith(" ")
        and _LABEL_RE.fullmatch(label) is not None
    )


def _valid_date(s) -> bool:
    return isinstance(s, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", s) is not None


def _valid_rp_id(s) -> bool:
    return isinstance(s, str) and len(s) <= 253 and re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", s) is not None


def _valid_generation(n) -> bool:
    return _is_int(n) and 1 <= n <= 2**53 - 1


def _valid_armor(lines) -> bool:
    return (
        isinstance(lines, list)
        and 3 <= len(lines) <= 2048
        and lines[0] == _ARMOR_BEGIN
        and lines[-1] == _ARMOR_END
        and all(isinstance(l, str) and re.fullmatch(r"[A-Za-z0-9+/=]{1,64}", l) for l in lines[1:-1])
    )


def _valid_keys(keys, rp_id, extra: tuple[str, ...]) -> bool:
    if not isinstance(keys, list) or not THRESHOLD <= len(keys) <= TOTAL_SHARES:
        return False
    labels, credentials = set(), set()
    for k in keys:
        if not isinstance(k, dict) or set(k) != {"label", "identity", *extra} or not _valid_label(k["label"]):
            return False
        try:
            ident = decode_identity(k["identity"])
        except (ValueError, UnicodeDecodeError):
            return False
        if ident["rp_id"] != rp_id:
            return False
        labels.add(k["label"].translate(_FOLD))
        credentials.add(ident["credential_id"])
    return len(labels) == len(keys) and len(credentials) == len(keys)


_PREFIX = '{\n  "format": "%s",\n' % FORMAT
_VERSION_LINE = '  "version": %d,\n' % VERSION


def _canonical_text(v: dict) -> str:
    """The one text a vault may have: members in order, two-space indent, final newline."""
    ordered = {
        "format": v["format"], "version": v["version"], "about": v["about"], "vault_id": v["vault_id"],
        "generation": v["generation"], "updated": v["updated"], "threshold": v["threshold"], "rp_id": v["rp_id"],
        "keys": [{"label": k["label"], "identity": k["identity"], "share": k["share"]} for k in v["keys"]],
        "payload": v["payload"],
    }
    return json.dumps(ordered, indent=2, ensure_ascii=False) + "\n"


def _canonical_payload(p: dict) -> bytes:
    ordered = {
        "format": p["format"], "version": p["version"], "vault_id": p["vault_id"], "generation": p["generation"],
        "updated": p["updated"], "rp_id": p["rp_id"],
        "keys": [{"label": k["label"], "identity": k["identity"]} for k in p["keys"]],
        "spare_shares": p["spare_shares"], "text": p["text"],
    }
    return json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_vault(text: str) -> dict:
    """Parse and strictly validate the text of a vault file.

    The file has exactly one valid form. What kind of failure to report is
    decided from the first two lines alone, so that it does not depend on how
    a particular JSON parser treats odd input.
    """
    if not isinstance(text, str):
        raise GoldeneyeError("not-a-vault")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:  # a lone surrogate
        raise GoldeneyeError("not-a-vault") from None
    if size > MAX_FILE_BYTES:
        raise GoldeneyeError("too-large")
    if not text.startswith(_PREFIX):
        raise GoldeneyeError("not-a-vault")
    rest = text[len(_PREFIX):]
    if not rest.startswith(_VERSION_LINE):
        if re.match(r'  "version": (0|[1-9][0-9]{0,8}),\n', rest):
            raise GoldeneyeError("unsupported-version")
        raise GoldeneyeError("malformed-vault")
    try:
        v = json.loads(text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except (ValueError, RecursionError):
        raise GoldeneyeError("malformed-vault") from None
    try:
        ok = (
            isinstance(v, dict)
            and set(v) == {"format", "version", "about", "vault_id", "generation", "updated", "threshold", "rp_id", "keys", "payload"}
            and v["format"] == FORMAT
            and _is_int(v["version"])
            and v["version"] == VERSION
            and v["about"] == ABOUT
            and isinstance(v["vault_id"], str)
            and re.fullmatch(r"[0-9a-f]{32}", v["vault_id"])
            and _valid_generation(v["generation"])
            and _valid_date(v["updated"])
            and _is_int(v["threshold"])
            and v["threshold"] == THRESHOLD
            and _valid_rp_id(v["rp_id"])
            and _valid_keys(v["keys"], v["rp_id"], ("share",))
            and all(_valid_armor(k["share"]) for k in v["keys"])
            and _valid_armor(v["payload"])
            # Exactly the canonical text: no other spelling of the same data is read.
            and text == _canonical_text(v)
        )
    except (ValueError, RecursionError, UnicodeError):
        ok = False
    if not ok:
        raise GoldeneyeError("malformed-vault")
    return v


def parse_vault_bytes(data: bytes) -> dict:
    """Read a vault from the bytes of a file. A byte order mark or invalid UTF-8 is refused, not repaired."""
    if not isinstance(data, (bytes, bytearray)):
        raise GoldeneyeError("not-a-vault")
    if len(data) > MAX_FILE_BYTES:
        raise GoldeneyeError("too-large")
    try:
        text = bytes(data).decode("utf-8")  # the "utf-8" codec keeps a byte order mark, which then fails the prefix test
    except UnicodeDecodeError:
        raise GoldeneyeError("not-a-vault") from None
    return parse_vault(text)


def _parse_payload(data: bytes) -> dict:
    try:
        p = json.loads(data.decode("utf-8"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        ok = (
            isinstance(p, dict)
            and set(p) == {"format", "version", "vault_id", "generation", "updated", "rp_id", "keys", "spare_shares", "text"}
            and p["format"] == PAYLOAD_FORMAT
            and _is_int(p["version"])
            and p["version"] == VERSION
            and isinstance(p["vault_id"], str)
            and re.fullmatch(r"[0-9a-f]{32}", p["vault_id"])
            and _valid_generation(p["generation"])
            and _valid_date(p["updated"])
            and _valid_rp_id(p["rp_id"])
            and _valid_keys(p["keys"], p["rp_id"], ())
            and isinstance(p["spare_shares"], list)
            and len(p["keys"]) + len(p["spare_shares"]) <= TOTAL_SHARES
            and all(isinstance(s, str) and re.fullmatch(r"[0-9a-f]{%d}" % (2 * SHARE_LEN), s) for s in p["spare_shares"])
            and all(s[-2:] != "00" for s in p["spare_shares"])
            and len({s[-2:] for s in p["spare_shares"]}) == len(p["spare_shares"])
            and isinstance(p["text"], str)
            # Exactly the canonical bytes. A lone surrogate cannot be encoded and fails here.
            and data == _canonical_payload(p)
        )
    except (ValueError, RecursionError, UnicodeError):
        ok = False
    if not ok:
        raise GoldeneyeError("payload-failed")
    return p


# ---------------------------------------------------------------------- age


def _b64_strict(text: str, padded: bool) -> bytes:
    try:
        raw = base64.b64decode(text + ("" if padded else "=" * (-len(text) % 4)), validate=True)
    except ValueError:
        raise ValueError("invalid base64") from None
    again = base64.b64encode(raw).decode()
    if (again if padded else again.rstrip("=")) != text:
        raise ValueError("non-canonical base64")
    return raw


def dearmor(lines: Sequence[str]) -> bytes:
    body = lines[1:-1]
    if lines[0] != _ARMOR_BEGIN or lines[-1] != _ARMOR_END or not body:
        raise ValueError("invalid armour")
    if any(len(l) != 64 for l in body[:-1]) or not 1 <= len(body[-1]) <= 64:
        raise ValueError("invalid armour line length")
    return _b64_strict("".join(body), padded=True)


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def _hkdf_extract(ikm: bytes, salt: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _parse_age(data: bytes) -> tuple[list[tuple[list[str], bytes]], bytes, bytes, bytes]:
    """Return (stanzas, header-up-to-and-including '---', mac, payload)."""
    lines_end = data.find(b"\n--- ")
    if lines_end < 0 or lines_end > 65536:
        raise ValueError("no age header")
    mac_end = data.find(b"\n", lines_end + 1)
    if mac_end < 0:
        raise ValueError("truncated age header")
    header_text = data[:lines_end].decode("ascii")
    lines = header_text.split("\n")
    if lines[0] != "age-encryption.org/v1":
        raise ValueError("unsupported age version")
    stanzas: list[tuple[list[str], bytes]] = []
    i = 1
    while i < len(lines):
        if not lines[i].startswith("-> "):
            raise ValueError("malformed stanza")
        args = lines[i][3:].split(" ")
        if not args or any(not a or not all(33 <= ord(c) <= 126 for c in a) for a in args):
            raise ValueError("malformed stanza arguments")
        i += 1
        body = ""
        while True:
            if i >= len(lines):
                raise ValueError("truncated stanza")
            line = lines[i]
            i += 1
            body += line
            if len(line) < 64:
                break
            if len(line) > 64:
                raise ValueError("stanza line too long")
        stanzas.append((args, _b64_strict(body, padded=False)))
    mac = _b64_strict(data[lines_end + 5 : mac_end].decode("ascii"), padded=False)
    if len(mac) != 32:
        raise ValueError("malformed header MAC")
    return stanzas, data[: lines_end + 4], mac, data[mac_end + 1 :]


def _age_payload(file_key: bytes, header: bytes, mac: bytes, payload: bytes) -> bytes:
    if len(file_key) != 16:
        raise ValueError("bad file key")
    expect = hmac.new(_hkdf(file_key, b"", b"header"), header, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, mac):
        raise ValueError("header MAC mismatch")
    if len(payload) < 16 + 16:
        raise ValueError("truncated payload")
    aead = ChaCha20Poly1305(_hkdf(file_key, payload[:16], b"payload"))
    body = payload[16:]
    chunk = 64 * 1024 + 16
    out = bytearray()
    count = (len(body) + chunk - 1) // chunk
    for n in range(count):
        piece = body[n * chunk : (n + 1) * chunk]
        last = n == count - 1
        if last and len(piece) == 16 and count > 1:
            raise ValueError("empty final chunk")
        nonce = n.to_bytes(11, "big") + (b"\x01" if last else b"\x00")
        out += aead.decrypt(nonce, piece, None)
    return bytes(out)


def _unwrap(key: bytes, body: bytes) -> bytes:
    if len(body) != 32:
        raise ValueError("bad wrapped file key length")
    return ChaCha20Poly1305(key).decrypt(bytes(12), body, None)


def age_decrypt_passphrase(data: bytes, passphrase: str) -> bytes:
    stanzas, header, mac, payload = _parse_age(data)
    if len(stanzas) != 1 or stanzas[0][0][0] != "scrypt" or len(stanzas[0][0]) != 3:
        raise ValueError("expected exactly one scrypt stanza")
    _, salt_text, log_n_text = stanzas[0][0]
    salt = _b64_strict(salt_text, padded=False)
    # Goldeneye writes one work factor only; anything else is refused before any work is spent on it.
    if len(salt) != 16 or log_n_text != str(SCRYPT_LOG_N):
        raise ValueError("bad scrypt parameters")
    kdf = Scrypt(salt=b"age-encryption.org/v1/scrypt" + salt, length=32, n=2**SCRYPT_LOG_N, r=8, p=1)
    return _age_payload(_unwrap(kdf.derive(passphrase.encode()), stanzas[0][1]), header, mac, payload)


def prf_inputs(nonce: bytes) -> tuple[bytes, bytes]:
    return FIDO2PRF_LABEL + b"\x01" + nonce, FIDO2PRF_LABEL + b"\x02" + nonce


def age_decrypt_fido2prf(data: bytes, identity: str, eval_prf: EvalPrf) -> bytes:
    stanzas, header, mac, payload = _parse_age(data)
    if len(stanzas) != 1 or stanzas[0][0][0] != FIDO2PRF_LABEL.decode() or len(stanzas[0][0]) != 2:
        raise ValueError("expected exactly one fido2prf stanza")
    nonce = _b64_strict(stanzas[0][0][1], padded=False)
    if len(nonce) != 16:
        raise ValueError("bad fido2prf nonce")
    first, second = eval_prf(identity, *prf_inputs(nonce))
    if len(first) != 32 or len(second) != 32:
        raise GoldeneyeError("no-prf")
    key = _hkdf_extract(first + second, FIDO2PRF_LABEL)
    return _age_payload(_unwrap(key, stanzas[0][1]), header, mac, payload)


# ------------------------------------------------------------------- shamir


def _gf_mul(a: int, b: int) -> int:
    """Multiply in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (the AES field)."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        b >>= 1
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
    return p


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError
    r = 1
    for _ in range(254):
        r = _gf_mul(r, a)
    return r


def shamir_combine(shares: Sequence[bytes]) -> bytes:
    """Lagrange interpolation at zero. Each share is y-bytes then one x byte."""
    xs = [s[-1] for s in shares]
    if len(shares) < 2 or len({len(s) for s in shares}) != 1 or len(set(xs)) != len(xs) or 0 in xs:
        raise ValueError("shares are not distinct and well formed")
    secret = bytearray(len(shares[0]) - 1)
    for i, share in enumerate(shares):
        basis = 1
        for j, xj in enumerate(xs):
            if i != j:
                basis = _gf_mul(basis, _gf_mul(xj, _gf_inv(xs[i] ^ xj)))
        for n in range(len(secret)):
            secret[n] ^= _gf_mul(share[n], basis)
    return bytes(secret)


# --------------------------------------------------------------- operations


def _find_key(vault: dict, label: str) -> dict:
    for k in vault["keys"]:
        if k["label"] == label:
            return k
    raise GoldeneyeError("invalid-input", "There is no key with that name in this vault.")


def unwrap_share(vault: dict, label: str, eval_prf: EvalPrf) -> bytes:
    key = _find_key(vault, label)
    try:
        share = age_decrypt_fido2prf(dearmor(key["share"]), key["identity"], eval_prf)
    except GoldeneyeError:
        raise
    except (ValueError, InvalidTag, UnicodeDecodeError):
        raise GoldeneyeError("wrong-key") from None
    # The last byte is the share's x-coordinate. Zero is the secret's own position: a "share"
    # there would let whoever wrote it choose the result of combining, so it is never accepted.
    if len(share) != SHARE_LEN or share[-1] == 0:
        raise GoldeneyeError("wrong-key")
    return share


def check_key(vault: dict, label: str, eval_prf: EvalPrf) -> bool:
    unwrap_share(vault, label, eval_prf)
    return True


def finish(vault: dict, shares: Sequence[bytes]) -> dict:
    """Combine two shares and decrypt the payload. Returns the payload with 'warnings' added."""
    try:
        if len(shares) != THRESHOLD or any(len(s) != SHARE_LEN for s in shares):
            raise ValueError("need exactly two shares")
        secret = shamir_combine(shares)
        payload = _parse_payload(age_decrypt_passphrase(dearmor(vault["payload"]), secret.hex()))
    except GoldeneyeError:
        raise
    except (ValueError, InvalidTag, UnicodeDecodeError):
        raise GoldeneyeError("payload-failed") from None
    if payload["vault_id"] != vault["vault_id"] or payload["rp_id"] != vault["rp_id"]:
        raise GoldeneyeError("payload-mismatch")
    warnings = []
    if payload["generation"] != vault["generation"] or payload["updated"] != vault["updated"]:
        warnings.append("header-version-altered")
    if payload["keys"] != [{"label": k["label"], "identity": k["identity"]} for k in vault["keys"]]:
        warnings.append("header-keys-altered")
    return {**payload, "warnings": warnings, "passphrase": secret.hex()}


def open_vault(vault: dict, labels: Sequence[str], eval_prf: EvalPrf) -> dict:
    if len(labels) != THRESHOLD:
        raise GoldeneyeError("invalid-input")
    if labels[0] == labels[1]:
        raise GoldeneyeError("same-key")
    _find_key(vault, labels[1])
    first = unwrap_share(vault, labels[0], eval_prf)
    second = unwrap_share(vault, labels[1], eval_prf)
    return finish(vault, [first, second])


# ----------------------------------------------------------------- hardware


def hardware_eval_prf(prompt: Callable[[str], None] = lambda m: print(m, file=sys.stderr)) -> EvalPrf:
    """Build a PRF evaluator that talks CTAP2 to the one hardware key plugged in.

    The relying party ID comes from the identity recorded in the vault file. No
    browser, domain or network is involved: outside a browser the RP ID is just
    a string sent to the key. User verification (the PIN) is always required,
    and the answer is refused unless the key reports that it checked it.
    """
    try:
        from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client, UserInteraction
        from fido2.ctap import CtapError
        from fido2.ctap2 import Ctap2
        from fido2.ctap2.pin import ClientPin
        from fido2.hid import CtapHidDevice
        from fido2.webauthn import PublicKeyCredentialDescriptor, PublicKeyCredentialRequestOptions
    except ImportError:
        raise GoldeneyeError("no-device", "The Python package 'fido2' is needed to talk to a hardware key: pip install fido2") from None

    class Interaction(UserInteraction):
        def __init__(self, device):
            self.device = device

        def prompt_up(self):
            prompt("Touch the key now.")

        def request_pin(self, permissions, rp_id):
            try:
                retries = ClientPin(Ctap2(self.device)).get_pin_retries()[0]
                prompt(f"This key allows {retries} more PIN attempt(s) before it locks permanently.")
                if retries <= 2:
                    prompt("Very few attempts are left. If you are not sure of the PIN, stop now (press Ctrl-C).")
            except Exception:  # the count is a courtesy; carry on without it
                pass
            return getpass.getpass("PIN for this key: ")

        def request_uv(self, permissions, rp_id):
            return True

    def eval_prf(identity: str, first: bytes, second: bytes) -> tuple[bytes, bytes]:
        ident = decode_identity(identity)
        devices = list(CtapHidDevice.list_devices())
        if len(devices) != 1:
            # Never guess: a PIN typed into the wrong key uses up one of its attempts.
            raise GoldeneyeError("no-device")
        return evaluate_on_device(devices[0], ident, first, second, Interaction(devices[0]))

    def evaluate_on_device(device, ident, first, second, interaction):
        rp_id = ident["rp_id"]
        # Before any PIN is asked for, ask the key silently (no touch, no PIN) whether it holds this
        # credential. A PIN typed into the wrong key would use up one of that key's few attempts.
        try:
            Ctap2(device).get_assertion(
                rp_id, os.urandom(32), [{"type": "public-key", "id": ident["credential_id"]}], options={"up": False}
            )
        except CtapError as e:
            if e.code == CtapError.ERR.NO_CREDENTIALS:
                raise GoldeneyeError("not-this-key") from None
            prompt("Could not confirm in advance that this is the right key. Check the name on the key before typing a PIN.")
        except Exception:
            prompt("Could not confirm in advance that this is the right key. Check the name on the key before typing a PIN.")
        origin = "http://localhost" if rp_id == "localhost" else f"https://{rp_id}"
        client = Fido2Client(device, DefaultClientDataCollector(origin), user_interaction=interaction)
        options = PublicKeyCredentialRequestOptions(
            challenge=os.urandom(32),
            rp_id=rp_id,
            allow_credentials=[PublicKeyCredentialDescriptor(type="public-key", id=ident["credential_id"])],
            user_verification="required",
            extensions={"prf": {"eval": {"first": first, "second": second}}},
        )
        prompt("You will be asked for the key's PIN. Then touch the key when it flashes.")
        try:
            assertion = client.get_assertion(options).get_response(0)
        except ClientError as e:
            cause = str(getattr(e, "cause", "") or e)
            if "PIN" in cause.upper():
                raise GoldeneyeError(
                    "pin",
                    f"The PIN was not accepted ({cause}). This is the right key, so the PIN is wrong. "
                    "Do not guess: the key locks permanently after too many wrong PINs in a row.",
                ) from None
            raise GoldeneyeError("cancelled", f"{MESSAGES['cancelled']} ({cause})") from None
        if not assertion.response.authenticator_data.flags & 0x04:
            raise GoldeneyeError("no-user-verification")
        results = (assertion.client_extension_results.get("prf") or {}).get("results") or {}
        out = tuple(_as_bytes(results.get(k)) for k in ("first", "second"))
        if any(o is None or len(o) != 32 for o in out):
            raise GoldeneyeError("no-prf")
        return out

    eval_prf.evaluate_on_device = evaluate_on_device  # for tests with a software device
    eval_prf.Interaction = Interaction
    return eval_prf


def _as_bytes(value):
    if value is None or isinstance(value, bytes):
        return value
    if isinstance(value, str):  # some versions return base64url text
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return bytes(value)


# ---------------------------------------------------------------------- cli


def _read_vault(path: str) -> dict:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise GoldeneyeError("too-large")
        with open(path, "rb") as f:
            return parse_vault_bytes(f.read())
    except OSError as e:
        raise GoldeneyeError("not-a-vault", f"Could not read {path}: {e}") from None


def _describe(vault: dict, out) -> None:
    print(f"Goldeneye vault {vault['vault_id']}", file=out)
    print(f"  version of this copy: {vault['generation']}, last changed {vault['updated']} (not verified until opened)", file=out)
    print(f"  opens with any {vault['threshold']} of these {len(vault['keys'])} keys:", file=out)
    for k in vault["keys"]:
        print(f"    - {k['label']}", file=out)
    print(f"  relying party ID: {vault['rp_id']}", file=out)


def _choose(vault: dict, already: Sequence[str], given: str | None) -> str:
    if given is not None:
        return given
    names = [k["label"] for k in vault["keys"] if k["label"] not in already]
    while True:
        for i, n in enumerate(names, 1):
            print(f"  {i}. {n}", file=sys.stderr)
        answer = input("Which key are you about to insert? Type its number: ").strip()
        if answer.isdigit() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]


def _safe_name(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", label).strip("-").lower() or "key"


def main(argv: Sequence[str] | None = None, eval_prf: EvalPrf | None = None) -> int:
    parser = argparse.ArgumentParser(description="Open a Goldeneye vault without a browser.")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("open", "check", "info"):
        p = sub.add_parser(name)
        p.add_argument("vault")
        if name != "info":
            p.add_argument("--key", action="append", default=[], help="name of a key, as written on it")
    p = sub.add_parser("extract")
    p.add_argument("vault")
    p.add_argument("directory")
    p = sub.add_parser("combine")
    p.add_argument("vault")
    p.add_argument("share", nargs=2, help="a share file as decrypted by age")
    p.add_argument("--print-passphrase", action="store_true", help="print the payload passphrase instead of decrypting")
    args = parser.parse_args(argv)
    err = sys.stderr

    try:
        vault = _read_vault(args.vault)
        if args.command == "info":
            _describe(vault, sys.stdout)
            return 0
        if args.command == "extract":
            os.makedirs(args.directory, exist_ok=True)
            names = set()
            for k in vault["keys"]:
                name = _safe_name(k["label"])
                while name in names:
                    name += "-x"
                names.add(name)
                with open(os.path.join(args.directory, f"share-{name}.age"), "wb") as f:
                    f.write(dearmor(k["share"]))
                with open(os.path.join(args.directory, f"identity-{name}.txt"), "w") as f:
                    f.write(k["identity"] + "\n")
            with open(os.path.join(args.directory, "payload.age"), "wb") as f:
                f.write(dearmor(vault["payload"]))
            print(f"Wrote the age files to {args.directory}. See docs/RECOVERY-BY-HAND.md for what to do with them.", file=err)
            return 0
        if args.command == "combine":
            shares = []
            for path in args.share:
                with open(path, "rb") as f:
                    shares.append(f.read(SHARE_LEN + 1))
            result = finish(vault, shares)
            if args.print_passphrase:
                print(result["passphrase"])
                return 0
        else:
            if eval_prf is None:
                eval_prf = hardware_eval_prf()
            _describe(vault, err)
            if args.command == "check":
                if len(args.key) > 1:
                    raise GoldeneyeError("invalid-input", "Check one key at a time.")
                label = _choose(vault, [], args.key[0] if args.key else None)
                _find_key(vault, label)
                print(f"Insert the key named '{label}' and remove any other.", file=err)
                check_key(vault, label, eval_prf)
                print(f"OK: the key '{label}', its PIN and this copy of the file work together. Nothing was revealed.")
                return 0
            if len(args.key) > 2:
                raise GoldeneyeError("invalid-input", "Two keys are needed, no more.")
            chosen: list[str] = []
            shares = []
            for n in range(THRESHOLD):
                label = _choose(vault, chosen, args.key[n] if n < len(args.key) else None)
                if label in chosen:
                    raise GoldeneyeError("same-key")
                _find_key(vault, label)
                chosen.append(label)
                print(f"Insert the key named '{label}' and remove any other.", file=err)
                if eval_prf.__module__ == __name__ and sys.stdin.isatty():
                    input("Press Enter when it is inserted. ")
                shares.append(unwrap_share(vault, label, eval_prf))
                print(f"The key '{label}' unlocked its part.", file=err)
            result = finish(vault, shares)
        if "header-version-altered" in result["warnings"]:
            print(f"WARNING: THIS MAY BE AN OUT-OF-DATE COPY. The outside of the file says version {vault['generation']} "
                  f"({vault['updated']}); the contents are version {result['generation']} ({result['updated']}). "
                  "The text below was written by two keyholders, but it may have been replaced since. "
                  "Compare the version with the printed guide and try every other copy of the file.", file=err)
        if "header-keys-altered" in result["warnings"]:
            print("WARNING: the list of keys on the outside of this file was altered after it was written. "
                  "The list shown below is the authentic one.", file=err)
        print(f"Opened. Version {result['generation']}, last changed {result['updated']}.", file=err)
        print("Keys enrolled: " + ", ".join(k["label"] for k in result["keys"]), file=err)
        print("-" * 60, file=err)
        try:  # a terminal that cannot show a character must not lose the rest of the text
            sys.stdout.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
        sys.stdout.write(result["text"])
        if not result["text"].endswith("\n"):
            sys.stdout.write("\n")
        return 0
    except GoldeneyeError as e:
        print(f"Could not continue: {e}", file=err)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=err)
        return 130


if __name__ == "__main__":
    sys.exit(main())
