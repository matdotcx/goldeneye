#!/bin/sh
# Builds release/goldeneye-kit and release/SHA256SUMS from the current checkout.
# Deterministic: the same commit gives the same bytes. Run `npm ci` first.
set -eu
cd "$(dirname "$0")/.."

rm -rf release
kit=release/goldeneye-kit
mkdir -p "$kit/recovery" "$kit/docs"

node tools/build.mjs
cp dist/goldeneye.html "$kit/goldeneye.html"

build_helper() { # GOOS GOARCH output-name
  (cd helper && CGO_ENABLED=0 GOOS="$1" GOARCH="$2" GOFLAGS=-mod=readonly \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "../$kit/$3" .)
}
build_helper windows amd64 goldeneye-helper-windows.exe
build_helper darwin  arm64 goldeneye-helper-mac
build_helper darwin  amd64 goldeneye-helper-mac-intel
build_helper linux   amd64 goldeneye-helper-linux
build_helper linux   arm64 goldeneye-helper-linux-arm64

cp recovery/goldeneye_recover.py recovery/requirements.txt "$kit/recovery/"
cp docs/FORMAT.md docs/RECOVERY-BY-HAND.md docs/OWNER-GUIDE.md docs/DESIGN.md "$kit/docs/"
cp docs/guide/recovery-guide.html "$kit/recovery-guide.html"

(cd "$kit" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | sed 's|^\./||' | while read -r f; do
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$f"; else shasum -a 256 "$f"; fi
done) > release/SHA256SUMS
cp release/SHA256SUMS "$kit/SHA256SUMS"
{
  echo "node $(node --version)"
  echo "$(go version)"
  echo "esbuild $(node -p "require('./node_modules/esbuild/package.json').version")"
} > release/BUILD-INFO.txt
echo "Kit written to $kit (toolchain in release/BUILD-INFO.txt; the same toolchain gives the same checksums)"
cat release/SHA256SUMS
