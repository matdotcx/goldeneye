"""The CTAP2 layer of the recovery tool, driven end to end against a software authenticator."""
import hashlib
import json
import pathlib

import pytest

import goldeneye_recover as g
from softctap import SoftCtapDevice
from softkey import VECTOR_KEYS

V = pathlib.Path(__file__).resolve().parents[2] / "test-vectors" / "v1"
VAULT = g.parse_vault((V / "vault-gen3-4keys.json").read_text())
TEXT = json.loads((V / "vectors.json").read_text())["files"]["vault-gen3-4keys.json"]["text"]
LABELS = ["Key A", "Key B", "Key C", "Key D"]


def through_devices(devices, pin="246810", prompts=None):
    """An EvalPrf that plugs in the right software device for each identity, as a person would."""
    hw = g.hardware_eval_prf(prompt=(prompts.append if prompts is not None else (lambda m: None)))

    class Interaction(hw.Interaction):
        def request_pin(self, permissions, rp_id):
            return pin

    def eval_prf(identity, first, second):
        ident = g.decode_identity(identity)
        device = next(d for d in devices if d.key.credential_id == ident["credential_id"])
        return hw.evaluate_on_device(device, ident, first, second, Interaction(device))

    return eval_prf


def test_opens_through_ctap_with_pin_and_touch():
    devices = [SoftCtapDevice(k) for k in VECTOR_KEYS]
    prompts = []
    got = g.open_vault(VAULT, ["Key C", "Key A"], through_devices(devices, prompts=prompts))
    assert got["text"] == TEXT
    assert [d.assertions for d in devices] == [1, 0, 1, 0]
    assert any("touch the key" in p for p in prompts)


def test_the_key_receives_the_webauthn_prf_salts():
    device = SoftCtapDevice(VECTOR_KEYS[1])
    g.check_key(VAULT, "Key B", through_devices([device]))
    step = json.loads((V / "vectors.json").read_text())["vault-gen3-4keys.json"]["keys"][1]
    assert device.salts_seen == [bytes.fromhex(step["hmac_secret_salt_first"] + step["hmac_secret_salt_second"])]
    first = bytes.fromhex(step["prf_input_first"])
    assert device.salts_seen[0][:32] == hashlib.sha256(b"WebAuthn PRF\x00" + first).digest()


def test_wrong_pin_is_reported_and_not_retried():
    device = SoftCtapDevice(VECTOR_KEYS[0])
    with pytest.raises(g.GoldeneyeError) as e:
        g.check_key(VAULT, "Key A", through_devices([device], pin="000000"))
    assert e.value.code == "pin"
    assert device.retries == 7, "exactly one attempt was spent"
    assert device.assertions == 0


def test_a_key_that_does_not_report_user_verification_is_refused():
    device = SoftCtapDevice(VECTOR_KEYS[0], report_uv=False)
    with pytest.raises(g.GoldeneyeError) as e:
        g.check_key(VAULT, "Key A", through_devices([device]))
    assert e.value.code == "no-user-verification"


def test_the_wrong_key_is_reported():
    wrong = SoftCtapDevice(VECTOR_KEYS[3])
    hw = g.hardware_eval_prf(prompt=lambda m: None)

    class Interaction(hw.Interaction):
        def request_pin(self, permissions, rp_id):
            return "246810"

    def eval_prf(identity, first, second):
        return hw.evaluate_on_device(wrong, g.decode_identity(identity), first, second, Interaction(wrong))

    with pytest.raises(g.GoldeneyeError) as e:
        g.check_key(VAULT, "Key A", eval_prf)
    assert e.value.code == "cancelled"
    assert wrong.retries == 8, "no PIN attempt was spent on a key that does not hold the credential"


def test_a_key_enrolled_for_another_rp_id_does_not_answer():
    device = SoftCtapDevice(VECTOR_KEYS[0], rp_id="example.org")
    with pytest.raises(g.GoldeneyeError) as e:
        g.check_key(VAULT, "Key A", through_devices([device]))
    assert e.value.code == "cancelled"
