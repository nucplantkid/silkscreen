#!/bin/sh
# Cross-compiles Silkscreen for all supported platforms into dist/ and writes
# dist/checksums.txt. install.sh / install.ps1 use these binaries, so the
# people installing Silkscreen do not need Go. (GitHub releases do the same via
# .goreleaser.yaml; this script is for local packages before that exists.)
#
#   sh scripts/build-dist.sh [version]
set -eu
cd "$(dirname "$0")/.."

ver="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo 0.1.0)}"
rm -rf dist
mkdir -p dist

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*}
  arch=${target#*/}
  out="dist/silk_${os}_${arch}"
  [ "$os" = windows ] && out="$out.exe"
  printf 'building %-32s ' "$out"
  GOTOOLCHAIN="${GOTOOLCHAIN:-local}" CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
    go build -trimpath -ldflags "-s -w -X main.toolVersion=$ver" -o "$out" ./cmd/silk
  echo ok
done

(cd dist && if command -v sha256sum >/dev/null 2>&1; then sha256sum silk_*; else shasum -a 256 silk_*; fi) > dist/checksums.txt
echo "wrote dist/checksums.txt (version $ver)"
