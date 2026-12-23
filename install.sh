#!/bin/sh
# narc installer.
#
#   curl -sSfL https://raw.githubusercontent.com/Andrea-Hasanllari/narc/main/install.sh | sh
#
# Downloads the latest release for this machine, verifies its checksum against
# the published SHA256SUMS, and installs it. POSIX sh, no bashisms — this has to
# work on whatever minimal box you are standing in front of.
#
# It will not install silently over a different narc: if one is already on PATH
# it says so and where. And it never needs root unless you ask for a system
# path — the default target is ~/.local/bin, which is where a field tool
# belongs anyway.
set -eu

REPO="Andrea-Hasanllari/narc"
BINDIR="${BINDIR:-$HOME/.local/bin}"
VERSION="${VERSION:-latest}"

say()  { printf '%s\n' "$*"; }
die()  { printf 'install: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---- refuse early, and explain -------------------------------------------
os=$(uname -s)
[ "$os" = "Linux" ] || die "narc is Linux-only by decision, and this is $os.
  Its depth comes from Linux kernel surface with no portable equivalent — see
  https://github.com/$REPO/blob/main/PORTING.md
  You can still diagnose Linux hosts from here over SSH once narc is installed
  on one of them."

case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "no release build for $(uname -m) — build from source: https://github.com/$REPO#build-from-source" ;;
esac

if have curl; then dl() { curl -sSfL "$1"; }; fetch() { curl -sSfL -o "$2" "$1"; }
elif have wget; then dl() { wget -qO- "$1"; }; fetch() { wget -qO "$2" "$1"; }
else die "need curl or wget"; fi

# ---- resolve the version --------------------------------------------------
if [ "$VERSION" = latest ]; then
  # The redirect target of /releases/latest is the tag; parsing that avoids
  # needing jq for the API response.
  VERSION=$(dl "https://api.github.com/repos/$REPO/releases/latest" |
    sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
  [ -n "$VERSION" ] || die "could not determine the latest version — set VERSION=v0.1.0 to pin one"
fi
num=${VERSION#v}

tarball="narc_${num}_linux_${arch}.tar.gz"
base="https://github.com/$REPO/releases/download/$VERSION"

tmp=$(mktemp -d) || die "mktemp failed"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "narc $VERSION ($arch)"
fetch "$base/$tarball" "$tmp/$tarball" || die "download failed: $base/$tarball"

# ---- verify before trusting ----------------------------------------------
# The two sums are compared here rather than by "sha256sum -c": BusyBox (Alpine)
# has no --ignore-missing, and its usage error looked like a bad download. What
# can't be verified isn't installed.
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download SHA256SUMS for $VERSION, so nothing was installed"
want=$(while read -r sum name; do
  if [ "${name#\*}" = "$tarball" ]; then printf '%s' "$sum"; fi
done <"$tmp/SHA256SUMS")
[ -n "$want" ] || die "SHA256SUMS for $VERSION does not list $tarball, so nothing was installed"

if have sha256sum; then got=$(sha256sum "$tmp/$tarball")
elif have shasum; then got=$(shasum -a 256 "$tmp/$tarball")
else die "need sha256sum or shasum to verify the download"; fi
[ "${got%% *}" = "$want" ] || die "checksum mismatch — do not use this download"
say "  checksum ok"

tar -xzf "$tmp/$tarball" -C "$tmp" || die "could not unpack $tarball"
[ -f "$tmp/narc" ] || die "archive did not contain a narc binary"

# ---- don't clobber something else silently -------------------------------
existing=$(command -v narc 2>/dev/null || true)
if [ -n "$existing" ] && [ "$existing" != "$BINDIR/narc" ]; then
  say "  ! another narc is already on PATH at $existing"
  say "    installing to $BINDIR/narc anyway; that one will keep winning unless you remove it"
fi

mkdir -p "$BINDIR" || die "cannot create $BINDIR"
install -m 0755 "$tmp/narc" "$BINDIR/narc" 2>/dev/null \
  || { cp "$tmp/narc" "$BINDIR/narc" && chmod 0755 "$BINDIR/narc"; } \
  || die "cannot write to $BINDIR — set BINDIR=/somewhere/writable"

say "  installed $BINDIR/narc"

case ":$PATH:" in
  *":$BINDIR:"*) ;;
  *) say ""
     say "  $BINDIR is not on your PATH. Add it:"
     say "    echo 'export PATH=\"\$PATH:$BINDIR\"' >> ~/.profile" ;;
esac

say ""
say "Start with:  narc doctor"
say "What it can do here:  narc caps"
