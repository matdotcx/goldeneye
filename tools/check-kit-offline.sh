#!/bin/sh
# Shows that the recovery tool in a built kit installs and decrypts with no
# network and no browser: a fresh Python environment, packages taken only from
# the wheels inside the kit, then a published test vector opened from its two
# published shares (the step a hardware key would otherwise perform).
set -eu
cd "$(dirname "$0")/.."
kit="$(pwd)/release/goldeneye-kit"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 -m venv "$work/venv"
py="$work/venv/bin/python"
[ -x "$py" ] || py="$work/venv/Scripts/python.exe"
PIP_NO_INDEX=1 "$py" -m pip install --quiet --disable-pip-version-check --no-index \
  --find-links "$kit/recovery/wheels" -r "$kit/recovery/requirements.txt"
"$py" -c "import fido2, cryptography; print('fido2', fido2.__name__, 'and cryptography', cryptography.__version__, 'installed from the kit alone')"

vectors="$kit/source/test-vectors/v1"
"$py" - "$vectors" "$work" <<'PY'
import json, pathlib, sys
v = json.loads((pathlib.Path(sys.argv[1]) / "vectors.json").read_text())
keys = v["vault-gen3-4keys.json"]["keys"]
for n in (0, 2):
    (pathlib.Path(sys.argv[2]) / f"share{n}").write_bytes(bytes.fromhex(keys[n]["share"]))
(pathlib.Path(sys.argv[2]) / "expected").write_text(v["files"]["vault-gen3-4keys.json"]["text"])
PY
"$py" "$kit/recovery/goldeneye_recover.py" info "$vectors/vault-gen3-4keys.json" >/dev/null
"$py" "$kit/recovery/goldeneye_recover.py" combine "$vectors/vault-gen3-4keys.json" "$work/share0" "$work/share2" > "$work/got" 2>/dev/null
cmp "$work/got" "$work/expected"
echo "The kit's recovery tool opened the test vector offline."
