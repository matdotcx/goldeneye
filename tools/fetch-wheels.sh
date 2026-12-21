#!/bin/sh
# Fetches the Python packages the recovery tool needs, as pre-built wheels for
# the platforms and Python versions listed below, into .cache/wheels, and checks
# every file against recovery/wheels.sha256. The kit carries these so that the
# recovery tool can be installed with no network (docs/RECOVERY-BY-HAND.md).
#
# To change a version: edit recovery/requirements.txt, delete .cache/wheels, run
# this with --update, review the diff of recovery/wheels.sha256, and commit it.
set -eu
cd "$(dirname "$0")/.."
out=.cache/wheels
mkdir -p "$out"

platforms="manylinux2014_x86_64 manylinux2014_aarch64 macosx_11_0_arm64 win_amd64"
pythons="3.11 3.12 3.13 3.14"

sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
listed() { sed 's/^[0-9a-f]*  //' recovery/wheels.sha256 | LC_ALL=C sort; }
present() { (cd "$out" && LC_ALL=C ls | LC_ALL=C sort); }

if [ "$(present)" != "$(listed)" ] || [ "${1:-}" = "--update" ]; then
  for plat in $platforms; do
    for py in $pythons; do
      python3 -m pip download --quiet --disable-pip-version-check --only-binary=:all: \
        --platform "$plat" --python-version "$py" --implementation cp -d "$out" -r recovery/requirements.txt
    done
  done
fi

if [ "${1:-}" = "--update" ]; then
  (cd "$out" && LC_ALL=C ls | LC_ALL=C sort | while read -r f; do sum "$f"; done) > recovery/wheels.sha256
  echo "recovery/wheels.sha256 rewritten: review the diff before committing"
  exit 0
fi

if [ "$(present)" != "$(listed)" ]; then
  echo "The wheels fetched are not exactly those listed in recovery/wheels.sha256:" >&2
  present >&2
  exit 1
fi
(cd "$out" && sum -c ../../recovery/wheels.sha256 >/dev/null) || { echo "A wheel does not match recovery/wheels.sha256" >&2; exit 1; }
echo "$(listed | wc -l | tr -d ' ') wheels present and verified against recovery/wheels.sha256"
