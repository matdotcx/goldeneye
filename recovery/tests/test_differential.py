"""The page's parser and this tool's parser must give the same verdict on every file.

tools/differential.mjs builds a fixed corpus of some thousands of altered vault
files and prints the page's verdict on each. This test gives the same bytes to
the recovery tool and requires the same answer: accepted, or refused with the
same code. The independent review found eleven kinds of file on which the two
disagreed; they are all in the corpus.
"""
import base64
import collections
import json
import pathlib
import shutil
import subprocess

import pytest

import goldeneye_recover as g

ROOT = pathlib.Path(__file__).resolve().parents[2]


def verdict(data: bytes) -> str:
    try:
        g.parse_vault_bytes(data)
        return "ok"
    except g.GoldeneyeError as e:
        return e.code
    except Exception as e:  # a crash is a finding, not a pass
        return f"crash: {type(e).__name__}"


@pytest.mark.skipif(shutil.which("node") is None or not (ROOT / "node_modules").exists(), reason="needs Node and the page's dependencies")
def test_page_and_tool_agree_on_every_file():
    out = subprocess.run(["node", "tools/differential.mjs"], cwd=ROOT, capture_output=True, check=True, timeout=600).stdout
    cases = [json.loads(line) for line in out.splitlines()]
    assert len(cases) > 4000
    seen = collections.Counter()
    disagreements = []
    for n, case in enumerate(cases):
        data = base64.b64decode(case["input"])
        mine = verdict(data)
        seen[case["verdict"]] += 1
        if mine != case["verdict"]:
            disagreements.append((n, case["verdict"], mine, data[:80]))
    assert not disagreements, f"{len(disagreements)} disagreements, first: {disagreements[:5]}"
    assert not any(v.startswith("crash") for v in seen), seen
    # The corpus must exercise every outcome, or agreement would mean little.
    for code in ("ok", "not-a-vault", "unsupported-version", "malformed-vault", "too-large"):
        assert seen[code] > 0, (code, seen)
    assert seen["ok"] >= 20, seen
