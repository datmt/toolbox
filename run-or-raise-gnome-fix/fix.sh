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
curl -fsSL "https://github.com/CZ-NIC/run-or-raise/archive/refs/tags/$tag.tar.gz" | tar -xz -C "$tmp" --strip-components=1
glib-compile-schemas "$tmp/schemas"

mkdir -p "$dst"
cp -r "$tmp"/{extension.js,prefs.js,convenience.js,metadata.json,shortcuts.default,lib,schemas,LICENSE} "$dst"/

echo "Installed $tag to $dst. Log out and back in, then:"
echo "  gnome-extensions enable $uuid"
echo "  gnome-extensions info $uuid   # want State: ACTIVE"
