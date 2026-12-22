#!/usr/bin/env bash
# Re-record docs/narc-doctor.gif.
#
# Everything on screen in that GIF is real narc output: a genuine CLOSE_WAIT
# pileup created by leak.py, against the machine's actual interface, route and
# resolvers. Nothing is mocked or hand-edited.
#
#   ./docs/demo/record.sh            # uses ./narc
#   NARC=/usr/local/bin/narc ./docs/demo/record.sh
#
# Requires podman. Nothing is installed on the host.
set -euo pipefail

cd "$(dirname "$0")/../.."
NARC="${NARC:-./narc}"
[ -x "$NARC" ] || { echo "no narc binary at $NARC — run: go build -o narc ." >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cp "$NARC" "$WORK/narc"
cp docs/demo/leak.py docs/demo/doctor.tape "$WORK/"
mkdir -p "$WORK/out"

# vhs renders the terminal in headless Chromium via go-rod, which downloads a
# pinned build to a deterministic path under $HOME. Pre-placing a wrapper there
# makes rod skip the download and use the distro's headless_shell instead.
ROD_REVISION=1321438
BROWSER_DIR="$WORK/home/.cache/rod/browser/chromium-${ROD_REVISION}"
mkdir -p "$BROWSER_DIR"
cat > "$BROWSER_DIR/chrome" <<'WRAPPER'
#!/bin/sh
exec /usr/lib64/chromium-browser/headless_shell --disable-gpu --disable-dev-shm-usage "$@"
WRAPPER
chmod +x "$BROWSER_DIR/chrome"

podman build -q -t narc-vhs -f docs/demo/Containerfile docs/demo >/dev/null

# Why these flags, all of which were needed to get a correct recording:
#
#   --userns=keep-id  run as a normal user, not container root. Chromium refuses
#                     to run as root without --no-sandbox, and vhs exposes no way
#                     to pass it. It also gives write access to the bind mount.
#   --network=host    share the machine's real network namespace. With podman's
#                     default networking, pasta copies the host's addresses into
#                     the container while the netns can't actually reach them, so
#                     narc correctly-but-uselessly reports the gateway as down.
#   --hostname        doctor prints the machine's name on its first line, and this
#                     recording is published.
#   HOME=/work/home   somewhere writable for the rod cache above.
podman run --rm \
  --userns=keep-id \
  --network=host \
  --hostname=laptop \
  -v "$WORK":/work:z \
  -e HOME=/work/home \
  -w /work \
  narc-vhs vhs /work/doctor.tape

cp "$WORK/out/narc-doctor.gif" docs/narc-doctor.gif
echo "wrote docs/narc-doctor.gif ($(du -h docs/narc-doctor.gif | cut -f1))"
