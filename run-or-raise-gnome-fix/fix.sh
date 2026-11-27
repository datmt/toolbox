#!/usr/bin/env bash
# Install upstream run-or-raise@edvard.cz with GNOME 51 support.
#   ./fix.sh          -> per-user, ~/.local/share (run as each affected user)
#   sudo ./fix.sh     -> /usr/share, all users (a distro package may overwrite it)
set -euo pipefail

uuid=run-or-raise@edvard.cz
tag=v49 # first upstream release with the GNOME 51 fix

if [[ $EUID -eq 0 ]]; then
  dst=/usr/share/gnome-shell/extensions/$uuid
else
  dst=$HOME/.local/share/gnome-shell/extensions/$uuid
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "[1/3] Downloading $tag from github.com (gives up if stalled for 30s)..."
curl -fL --progress-bar --retry 2 --connect-timeout 15 --speed-limit 1000 --speed-time 30 \
  -o "$tmp/src.tar.gz" "https://github.com/CZ-NIC/run-or-raise/archive/refs/tags/$tag.tar.gz" ||
  { echo "Download failed. Check access to github.com, then run again." >&2; exit 1; }
tar -xzf "$tmp/src.tar.gz" -C "$tmp" --strip-components=1

echo "[2/3] Compiling settings schema..."
glib-compile-schemas "$tmp/schemas"

echo "[3/3] Installing to $dst..."
mkdir -p "$dst"
cp -r "$tmp"/{extension.js,prefs.js,convenience.js,metadata.json,shortcuts.default,lib,schemas,LICENSE} "$dst"/

echo "Done: installed $tag. Log out and back in, then:"
echo "  gnome-extensions enable $uuid"
echo "  gnome-extensions info $uuid   # want State: ACTIVE"
