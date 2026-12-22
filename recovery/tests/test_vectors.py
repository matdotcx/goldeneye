"""The Python tool, which shares no code with the page, must open the files the page's code wrote."""
import hashlib
import itertools
import json
import pathlib

import pytest

import goldeneye_recover as g
from softkey import VECTOR_KEYS, authenticator

V = pathlib.Path(__file__).resolve().parents[2] / "test-vectors" / "v1"
VECTORS = json.loads((V / "vectors.json").read_text())


def load(name):
    return g.parse_vault((V / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(VECTORS["files"]))
def test_every_pair_opens(name):
    want = VECTORS["files"][name]
    vault = load(name)
    labels = [k["label"] for k in vault["keys"]]
    for a, b in itertools.permutations(labels, 2):
        got = g.open_vault(vault, [a, b], authenticator())
        assert got["text"] == want["text"]
        assert got["generation"] == want["generation"]
        assert got["updated"] == want["updated"]
        assert [k["label"] for k in got["keys"]] == want["keys"]
        assert got["warnings"] == want.get("warnings", [])


@pytest.mark.parametrize("name", sorted(VECTORS["files"]))
def test_no_single_key_opens(name):
    vault = load(name)
    labels = [k["label"] for k in vault["keys"]]
    for i, a in enumerate(labels):
        alone = authenticator([VECTOR_KEYS[i]])
        with pytest.raises(g.GoldeneyeError) as e:
            g.open_vault(vault, [a, a], alone)
        assert e.value.code == "same-key"
        for b in labels:
            if a != b:
                with pytest.raises(g.GoldeneyeError) as e:
                    g.open_vault(vault, [a, b], alone)
                assert e.value.code == "cancelled"


@pytest.mark.parametrize("name", sorted(VECTORS["negative"]))
def test_negative(name):
    case = VECTORS["negative"][name]
    with pytest.raises(g.GoldeneyeError) as e:
        g.open_vault(g.parse_vault((V / "negative" / name).read_text(encoding="utf-8")), case["open"], authenticator())
    assert e.value.code == case["expect"]


def test_without_user_verification_fails():
    vault = load("vault-gen3-4keys.json")
    with pytest.raises(g.GoldeneyeError) as e:
        g.open_vault(vault, ["Key A", "Key B"], authenticator(uv=False))
    assert e.value.code == "wrong-key"


def test_published_intermediate_values():
    """Each published step is recomputed here from the step before it."""
    steps = VECTORS["vault-gen3-4keys.json"]
    vault = load("vault-gen3-4keys.json")
    shares = []
    for key, entry, soft in zip(steps["keys"], vault["keys"], VECTOR_KEYS):
        ident = g.decode_identity(entry["identity"])
        assert entry["identity"] == key["identity"]
        assert ident["credential_id"].hex() == key["credential_id"] == soft.credential_id.hex()
        assert ident["rp_id"] == "localhost"
        assert soft.with_uv.hex() == key["cred_random_with_uv"]
        nonce = bytes.fromhex(key["stanza_nonce"])
        first, second = g.prf_inputs(nonce)
        assert (first.hex(), second.hex()) == (key["prf_input_first"], key["prf_input_second"])
        salts = [hashlib.sha256(b"WebAuthn PRF\x00" + x).digest() for x in (first, second)]
        assert [s.hex() for s in salts] == [key["hmac_secret_salt_first"], key["hmac_secret_salt_second"]]
        outs = [soft.hmac_secret(s) for s in salts]
        assert [o.hex() for o in outs] == [key["prf_output_first"], key["prf_output_second"]]
        assert g._hkdf_extract(outs[0] + outs[1], g.FIDO2PRF_LABEL).hex() == key["stanza_key"]
        share = g.unwrap_share(vault, entry["label"], authenticator())
        assert share.hex() == key["share"]
        shares.append(share)
    for a, b in itertools.combinations(shares, 2):
        assert g.shamir_combine([a, b]).hex() == steps["secret"]
    # Spare shares lie on the same line as the issued ones.
    for spare in steps["spare_shares"]:
        assert g.shamir_combine([bytes.fromhex(spare), shares[0]]).hex() == steps["secret"]
    assert g.shamir_combine(shares).hex() == steps["secret"]
    assert steps["payload_passphrase"] == steps["secret"]


def test_one_share_is_consistent_with_every_secret():
    """Information-theoretic: for any candidate secret there is a second share that makes one share fit it."""
    share = bytes.fromhex(VECTORS["vault-gen3-4keys.json"]["keys"][0]["share"])
    x1 = share[-1]
    x2 = 1 if x1 != 1 else 2
    for candidate in (bytes(32), bytes([0xFF]) * 32, hashlib.sha256(b"any").digest()):
        # Solve for the y-values at x2 on the line through (0, candidate) and (x1, share).
        other = bytearray()
        for s, y in zip(candidate, share[:-1]):
            slope = g._gf_mul(s ^ y, g._gf_inv(x1))
            other.append(s ^ g._gf_mul(slope, x2))
        assert g.shamir_combine([share, bytes(other) + bytes([x2])]) == candidate


def test_shamir_refuses_bad_shares():
    a = bytes(32) + b"\x01"
    for bad in ([a], [a, a], [a, bytes(32) + b"\x00"], [a, bytes(31) + b"\x02"]):
        with pytest.raises(ValueError):
            g.shamir_combine(bad)


def test_gf_arithmetic():
    assert g._gf_mul(0x57, 0x83) == 0xC1  # the worked example in FIPS 197
    for a in range(1, 256):
        assert g._gf_mul(a, g._gf_inv(a)) == 1


def test_strict_parsing():
    text = (V / "vault-gen3-4keys.json").read_text()
    for bad, code in [
        ("", "not-a-vault"),
        ("[]", "not-a-vault"),
        (text[:100], "not-a-vault"),
        (text.replace('"version": 1', '"version": 1, "version": 1'), "not-a-vault"),
        (text.replace('"version": 1', '"version": true'), "unsupported-version"),
        (text.replace('"version": 1', '"version": 1.0'), "unsupported-version"),
        (text.replace('"threshold": 2', '"threshold": 2.5'), "malformed-vault"),
        (text.replace('"Key A"', '"Key\\u0000A"'), "malformed-vault"),
        (" " * (2 * 1024 * 1024), "too-large"),
    ]:
        with pytest.raises(g.GoldeneyeError) as e:
            g.parse_vault(bad)
        assert e.value.code == code, bad[:40]


def test_cli_open_and_check(capsys):
    path = str(V / "vault-gen3-4keys.json")
    assert g.main(["open", path, "--key", "Key D", "--key", "Key B"], eval_prf=authenticator()) == 0
    out = capsys.readouterr()
    assert out.out == VECTORS["files"]["vault-gen3-4keys.json"]["text"]
    assert "Opened. Version 3" in out.err
    assert g.main(["check", path, "--key", "Key C"], eval_prf=authenticator()) == 0
    assert "Nothing was revealed" in capsys.readouterr().out
    assert g.main(["open", path, "--key", "Key A", "--key", "Key A"], eval_prf=authenticator()) == 1
    assert "Two different keys" in capsys.readouterr().err
    assert g.main(["open", str(V / "negative" / "version-2.json")], eval_prf=authenticator()) == 1
    assert "different version" in capsys.readouterr().err
    assert g.main(["info", path]) == 0
    assert "Key D" in capsys.readouterr().out
