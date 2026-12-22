"""Route C: the stock `age` command decrypts the payload that the page's code wrote."""
import json
import os
import pathlib
import pty
import shutil
import subprocess

import pytest

import goldeneye_recover as g
from softkey import authenticator

V = pathlib.Path(__file__).resolve().parents[2] / "test-vectors" / "v1"
VECTORS = json.loads((V / "vectors.json").read_text())
AGE = shutil.which("age")


def age_decrypt_with_passphrase(path: pathlib.Path, passphrase: str) -> bytes:
    """Run `age -d`, typing the passphrase on a pseudo-terminal as a person would."""
    out_r, out_w = os.pipe()
    pid, fd = pty.fork()
    if pid == 0:
        os.dup2(out_w, 1)
        os.execv(AGE, [AGE, "-d", str(path)])
    os.close(out_w)
    seen = b""
    while b"passphrase" not in seen.lower():
        seen += os.read(fd, 1024)
    os.write(fd, passphrase.encode() + b"\n")
    data = b""
    while chunk := os.read(out_r, 65536):
        data += chunk
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0, seen
    return data


@pytest.mark.skipif(AGE is None, reason="the age command is not installed")
def test_age_cli_decrypts_the_payload(tmp_path, capsys):
    name = "vault-gen3-4keys.json"
    assert g.main(["extract", str(V / name), str(tmp_path)]) == 0
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == [
        "identity-key-a.txt", "identity-key-b.txt", "identity-key-c.txt", "identity-key-d.txt", "payload.age",
        "share-key-a.age", "share-key-b.age", "share-key-c.age", "share-key-d.age",
    ]
    assert (tmp_path / "identity-key-a.txt").read_text().startswith("AGE-PLUGIN-FIDO2PRF-1")
    # The share files are binary age files with a single fido2prf stanza, as age-plugin-fido2prf expects.
    head = (tmp_path / "share-key-a.age").read_bytes().split(b"\n")
    assert head[0] == b"age-encryption.org/v1" and head[1].startswith(b"-> age-encryption.org/fido2prf ")
    # Decrypting them needs hardware. Stand in for that one step, writing the shares as `age -d` would.
    vault = g.parse_vault_bytes((V / name).read_bytes())
    for label, short in (("Key B", "b"), ("Key D", "d")):
        (tmp_path / f"share-{short}.bin").write_bytes(g.unwrap_share(vault, label, authenticator()))
    capsys.readouterr()
    assert g.main(["combine", str(V / name), str(tmp_path / "share-b.bin"), str(tmp_path / "share-d.bin"), "--print-passphrase"]) == 0
    passphrase = capsys.readouterr().out.strip()
    assert passphrase == VECTORS[name]["payload_passphrase"]
    plain = json.loads(age_decrypt_with_passphrase(tmp_path / "payload.age", passphrase))
    assert plain["text"] == VECTORS["files"][name]["text"]
    assert plain["format"] == "goldeneye-payload"
    # And the tool's own finish from the two share files prints the same text.
    assert g.main(["combine", str(V / name), str(tmp_path / "share-b.bin"), str(tmp_path / "share-d.bin")]) == 0
    assert capsys.readouterr().out == plain["text"]


@pytest.mark.skipif(AGE is None, reason="the age command is not installed")
def test_age_cli_refuses_a_wrong_passphrase(tmp_path):
    g.main(["extract", str(V / "vault-gen3-4keys.json"), str(tmp_path)])
    with pytest.raises(AssertionError):
        age_decrypt_with_passphrase(tmp_path / "payload.age", "00" * 32)
