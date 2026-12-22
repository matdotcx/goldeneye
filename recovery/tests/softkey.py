"""Software model of a key's PRF, the same model as tests/lib/softkey.mjs."""
import hashlib
import hmac

import goldeneye_recover as g


def _derive(seed: str, what: str) -> bytes:
    return hashlib.sha256(f"goldeneye test key|{seed}|{what}".encode()).digest()


class SoftKey:
    def __init__(self, seed: str):
        self.credential_id = _derive(seed, "credential id")
        self.with_uv = _derive(seed, "cred random with uv")
        self.without_uv = _derive(seed, "cred random without uv")

    def hmac_secret(self, salt: bytes, uv: bool = True) -> bytes:
        return hmac.new(self.with_uv if uv else self.without_uv, salt, hashlib.sha256).digest()

    def prf(self, data: bytes, uv: bool = True) -> bytes:
        return self.hmac_secret(hashlib.sha256(b"WebAuthn PRF\x00" + data).digest(), uv)


VECTOR_KEYS = [SoftKey(f"vector-{n}") for n in ("alpha", "bravo", "charlie", "delta")]


def authenticator(keys=VECTOR_KEYS, uv=True):
    def eval_prf(identity, first, second):
        want = g.decode_identity(identity)["credential_id"]
        for k in keys:
            if k.credential_id == want:
                return k.prf(first, uv), k.prf(second, uv)
        raise g.GoldeneyeError("cancelled")

    return eval_prf
