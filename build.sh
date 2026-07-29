#!/usr/bin/env bash
# Cross-compile narc into ./dist.
#
# Linux is narc's supported target (see PORTING.md) — amd64 covers laptops,
# servers and jump boxes; arm64 covers Pi-class field boxes and ARM servers.
# CGO is off so both are static binaries you can drop on a USB stick.
set -euo pipefail

cd "$(dirname "$0")"

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
OUT=dist
rm -rf "$OUT"
mkdir -p "$OUT"

build() {
  local os=$1 arch=$2
  local bin="${OUT}/narc-${os}-${arch}"
  echo "→ ${os}/${arch}"
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "$bin" .
  chmod +x "$bin"
}

build linux amd64
build linux arm64

( cd "$OUT" && sha256sum narc-linux-* > SHA256SUMS )

echo
echo "built narc ${VERSION} →"
ls -l "$OUT"
