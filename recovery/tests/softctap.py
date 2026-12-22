"""A software CTAP2 authenticator, enough to exercise the recovery tool's hardware layer.

It implements getInfo, clientPIN (protocol 2) and getAssertion with the
hmac-secret extension, following the CTAP 2.1 specification. It is a model
written for these tests, not a certified authenticator: passing against it
shows the tool drives python-fido2 coherently, not that it works on a YubiKey.
"""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2.pin import PinProtocolV2
from fido2.hid import CAPABILITY, CTAPHID

P2 = PinProtocolV2()


class SoftCtapDevice(CtapDevice):
    def __init__(self, softkey, pin="246810", rp_id="localhost", report_uv=True):
        self.key = softkey
        self.pin = pin
        self.rp_id = rp_id
        self.report_uv = report_uv
        self.retries = 8
        self.token = os.urandom(32)
        self.agreement = ec.generate_private_key(ec.SECP256R1())
        self.signing = ec.generate_private_key(ec.SECP256R1())
        self.assertions = 0
        self.salts_seen = []
        self.pin_attempts = 0

    capabilities = CAPABILITY.CBOR

    @classmethod
    def list_devices(cls):
        return iter(())

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        assert cmd == CTAPHID.CBOR
        handler = {0x04: self.get_info, 0x06: self.client_pin, 0x02: self.get_assertion}.get(data[0])
        if handler is None:
            return bytes([CtapError.ERR.INVALID_COMMAND])
        try:
            result = handler(cbor.decode(data[1:]) if len(data) > 1 else {})
        except CtapError as e:
            return bytes([e.code])
        return b"\x00" + (cbor.encode(result) if result is not None else b"")

    def get_info(self, _):
        return {
            1: ["FIDO_2_0", "FIDO_2_1"],
            2: ["hmac-secret"],
            3: bytes(16),
            4: {"rk": True, "up": True, "clientPin": True, "pinUvAuthToken": True},
            6: [2],
        }

    def _shared(self, cose):
        peer = ec.EllipticCurvePublicNumbers(int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"), ec.SECP256R1()).public_key()
        return P2.kdf(self.agreement.exchange(ec.ECDH(), peer))

    def client_pin(self, req):
        sub = req[2]
        if sub == 1:
            return {3: self.retries}
        if sub == 2:
            n = self.agreement.public_key().public_numbers()
            return {1: {1: 2, 3: -25, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}}
        if sub in (5, 9):
            shared = self._shared(req[3])
            if self.retries == 0:
                raise CtapError(CtapError.ERR.PIN_BLOCKED)
            self.retries -= 1
            self.pin_attempts += 1
            if P2.decrypt(shared, req[6]) != hashlib.sha256(self.pin.encode()).digest()[:16]:
                raise CtapError(CtapError.ERR.PIN_INVALID)
            self.retries = 8
            return {2: P2.encrypt(shared, self.token)}
        raise CtapError(CtapError.ERR.INVALID_SUBCOMMAND)

    def get_assertion(self, req):
        rp_id, client_data_hash, allow = req[1], req[2], req.get(3, [])
        options = req.get(5, {})
        if rp_id != self.rp_id or not any(c["id"] == self.key.credential_id for c in allow):
            raise CtapError(CtapError.ERR.NO_CREDENTIALS)
        verified = False
        if 6 in req:
            if not hmac.compare_digest(hmac.new(self.token, client_data_hash, hashlib.sha256).digest(), req[6]):
                raise CtapError(CtapError.ERR.PIN_AUTH_INVALID)
            verified = True
        flags = 0x01 if options.get("up", True) else 0x00
        if verified and self.report_uv:
            flags |= 0x04
        ext = b""
        hs = (req.get(4) or {}).get("hmac-secret")
        if hs is not None and options.get("up", True):
            shared = self._shared(hs[1])
            if not hmac.compare_digest(P2.authenticate(shared, hs[2]), hs[3]):
                raise CtapError(CtapError.ERR.EXTENSION_FIRST)
            salts = P2.decrypt(shared, hs[2])
            self.salts_seen.append(salts)
            out = b"".join(self.key.hmac_secret(salts[i : i + 32], uv=verified) for i in range(0, len(salts), 32))
            ext = cbor.encode({"hmac-secret": P2.encrypt(shared, out)})
            flags |= 0x80
            self.assertions += 1
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + (1).to_bytes(4, "big") + ext
        signature = self.signing.sign(auth_data + client_data_hash, ec.ECDSA(hashes.SHA256()))
        return {1: {"type": "public-key", "id": self.key.credential_id}, 2: auth_data, 3: signature}
