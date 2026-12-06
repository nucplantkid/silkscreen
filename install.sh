#!/bin/sh
# silk installer for Linux and macOS. No Go installation needed.
#
#   sh install.sh                      from the Silkscreen folder (uses the bundled binary in dist/)
#   curl -fsSL https://raw.githubusercontent.com/nucplantkid/silkscreen/main/install.sh | sh
#
# Where the Silkscreen binary comes from, in this order:
#   1. dist/silk_<os>_<arch> next to this script (prebuilt, checksum-verified)
#   2. a GitHub release download (checksum-verified)        when SILK_REPO is set
#   3. a source build with Go                                 SILK_FROM_SOURCE=1, or as last resort
# Then the guided installer ("silk install") takes over.
#
# Environment:
#   SILK_REPO         GitHub repo to download from  (default: nucplantkid/silkscreen)
#   SILK_VERSION      release tag, e.g. v0.2.0      (default: latest)
#   SILK_FROM_SOURCE  1 = always build from source (for Silkscreen developers)
# Extra arguments are passed to "silk install", e.g.  sh install.sh --yes
set -eu

REPO="${SILK_REPO:-nucplantkid/silkscreen}"
VERSION="${SILK_VERSION:-latest}"

say()  { printf '%s\n' "$*"; }
fail() { printf 'silk installer: %s\n' "$*" >&2; exit 1; }

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t silk)
trap 'rm -rf "$tmp"' EXIT INT TERM

# ---- platform
case "$(uname -s)" in
  Linux)  os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported OS $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
  x86_64|amd64)  arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail "unsupported CPU $(uname -m)" ;;
esac

# ---- where is this script? ("sh install.sh", "./install.sh", "sh path/to/install.sh")
script_dir=""
case "$0" in
  install.sh|*/install.sh) script_dir=$(cd "$(dirname "$0")" && pwd) ;;
esac

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# verify FILE NAME SUMSFILE: NAME must be listed in SUMSFILE with FILE's hash
verify() {
  expected=$(grep " $2\$" "$3" | cut -d' ' -f1)
  [ -n "$expected" ] || fail "$2 is not listed in $(basename "$3")"
  actual=$(sha256 "$1")
  [ "$expected" = "$actual" ] || fail "checksum mismatch for $2 (expected $expected, got $actual)"
}

build_from_source() {
  command -v go >/dev/null 2>&1 || fail "building from source needs Go 1.21+ (https://go.dev/dl/)"
  say "Building Silkscreen from source in $script_dir ..."
  ver=$(cd "$script_dir" && git describe --tags --always --dirty 2>/dev/null || echo dev)
  (cd "$script_dir" && GOTOOLCHAIN="${GOTOOLCHAIN:-local}" CGO_ENABLED=0 \
     go build -trimpath -ldflags "-s -w -X main.toolVersion=$ver" -o "$tmp/silk" ./cmd/silk) ||
    fail "go build failed (Go 1.21 or newer required; you have: $(go version 2>/dev/null))"
}

bundled="$script_dir/dist/silk_${os}_${arch}"
has_source=false
[ -n "$script_dir" ] && [ -f "$script_dir/cmd/silk/main.go" ] && has_source=true

if [ "${SILK_FROM_SOURCE:-0}" = 1 ]; then
  $has_source || fail "SILK_FROM_SOURCE=1 but this is not an Silkscreen source folder"
  build_from_source

elif [ -n "$script_dir" ] && [ -f "$bundled" ]; then
  # 1. prebuilt binary shipped next to this script
  say "Using bundled binary dist/silk_${os}_${arch}"
  if [ -f "$script_dir/dist/checksums.txt" ]; then
    verify "$bundled" "silk_${os}_${arch}" "$script_dir/dist/checksums.txt"
    say "Checksum OK."
  fi
  cp "$bundled" "$tmp/silk"

elif case "$REPO" in YOUR_GITHUB_USER/*) false ;; *) true ;; esac; then
  # 2. download a GitHub release
  asset="silk_${os}_${arch}.tar.gz"
  if [ "$VERSION" = latest ]; then
    base="https://github.com/$REPO/releases/latest/download"
  else
    base="https://github.com/$REPO/releases/download/$VERSION"
  fi
  if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL "$1" -o "$2"; }
  elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -qO "$2" "$1"; }
  else
    fail "need curl or wget"
  fi
  say "Downloading $asset ($VERSION) from $REPO ..."
  fetch "$base/$asset" "$tmp/$asset" || fail "download failed: $base/$asset"
  fetch "$base/checksums.txt" "$tmp/checksums.txt" || fail "could not download checksums.txt"
  verify "$tmp/$asset" "$asset" "$tmp/checksums.txt"
  say "Checksum OK."
  tar -xzf "$tmp/$asset" -C "$tmp" silk

elif $has_source; then
  # 3. last resort: build it
  say "No prebuilt binary for ${os}/${arch} found in dist/."
  build_from_source

else
  fail "no Silkscreen binary available for ${os}/${arch}.
  Run this script from the Silkscreen folder that contains dist/, or set SILK_REPO=<owner>/silkscreen."
fi

chmod +x "$tmp/silk"

# Run the guided installer. When piped through "curl | sh", stdin is the
# script itself, so questions are read from the terminal instead. Without a
# terminal (CI), install with defaults.
if (exec </dev/tty) 2>/dev/null; then
  "$tmp/silk" install "$@" </dev/tty
else
  "$tmp/silk" install --yes "$@"
fi
