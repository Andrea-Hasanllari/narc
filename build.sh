#!/usr/bin/env bash
# Build narc.
#
#   ./build.sh            cross-compile release binaries into ./dist
#   ./build.sh --dev      build ./narc for this machine, quickly
#
# Linux is narc's supported target (see PORTING.md) — amd64 covers laptops,
# servers and jump boxes; arm64 covers Pi-class field boxes and ARM servers.
# CGO is off so both are static binaries you can drop on a USB stick.
#
# **No Go toolchain required.** If `go` isn't on PATH this script re-runs itself
# inside a golang container, which is how narc is developed on machines that
# don't have Go installed. Nothing else about the build changes.
set -euo pipefail

cd "$(dirname "$0")"

DEV=0
[ "${1:-}" = "--dev" ] || [ "${1:-}" = "-d" ] && DEV=1

# ---- toolchain ---------------------------------------------------------------
# Re-exec in a container when there's no local Go. NARC_BUILD_CONTAINERISED stops
# that from recursing if the image somehow lacks go too.
if ! command -v go >/dev/null 2>&1 && [ -z "${NARC_BUILD_CONTAINERISED:-}" ]; then
  ENGINE=""
  for e in podman docker; do command -v "$e" >/dev/null 2>&1 && { ENGINE=$e; break; }; done
  if [ -z "$ENGINE" ]; then
    cat >&2 <<'MSG'
build.sh: no Go toolchain and no container engine.

Install either:
  sudo dnf install golang            # or your distro's equivalent
  sudo dnf install podman            # and re-run this script — it will use it
MSG
    exit 1
  fi

  # A persistent module/build cache, or every run re-downloads the dependencies.
  CACHE="${NARC_GO_CACHE:-$HOME/.cache/narc-go}"
  mkdir -p "$CACHE/mod" "$CACHE/build"

  echo "→ no local Go; building in $ENGINE (golang:1.26)"
  # Keep the output owned by you rather than by container root. Docker does not
  # know podman's keep-id; "docker" may also be podman under another name.
  OWNER=(--userns=keep-id)
  if ! "$ENGINE" --version | grep -qi podman; then OWNER=(--user "$(id -u):$(id -g)"); fi
  # HOME=/tmp matters: without it Go writes telemetry into the source tree.
  exec "$ENGINE" run --rm "${OWNER[@]}" \
    -v "$PWD":/src:z -v "$CACHE":/cache:z -w /src \
    -e HOME=/tmp -e GOFLAGS=-mod=mod \
    -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
    -e NARC_BUILD_CONTAINERISED=1 \
    docker.io/library/golang:1.26 ./build.sh "$@"
fi

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
LDFLAGS="-s -w -X main.version=${VERSION}"

# ---- dev build ---------------------------------------------------------------
if [ "$DEV" = 1 ]; then
  CGO_ENABLED=0 go build -ldflags "$LDFLAGS" -o narc .
  echo "built ./narc ${VERSION}"
  exit 0
fi

# ---- release builds ----------------------------------------------------------
OUT=dist
rm -rf "$OUT"
mkdir -p "$OUT"

build() {
  local os=$1 arch=$2
  local bin="${OUT}/narc-${os}-${arch}"
  echo "→ ${os}/${arch}"
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 \
    go build -trimpath -ldflags "$LDFLAGS" -o "$bin" .
  chmod +x "$bin"
}

build linux amd64
build linux arm64

( cd "$OUT" && sha256sum narc-linux-* > SHA256SUMS )

echo
echo "built narc ${VERSION} →"
ls -l "$OUT"

# Release artefacts also carry the licences, the man page and shell completions,
# so a tarball built here matches what goreleaser publishes.
cp LICENSE THIRD_PARTY_LICENSES.txt dist/
if [ -d dist ] && [ -f docs/narc.1 ]; then
  mkdir -p dist/man dist/completions
  cp docs/narc.1 dist/man/ 2>/dev/null || true
  cp completions/narc.* dist/completions/ 2>/dev/null || true
fi
