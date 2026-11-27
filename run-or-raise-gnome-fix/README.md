# run-or-raise-gnome-fix

Fixes the [run-or-raise](https://github.com/CZ-NIC/run-or-raise) GNOME extension (`run-or-raise@edvard.cz`) on GNOME Shell 51, where it shows as out of date / `State: ERROR`.

It installs upstream release v49, which supports GNOME 51. The extension does not need to be installed beforehand.

## Use

Per user (installs to `~/.local/share/gnome-shell/extensions/`):

```sh
curl -fsSL https://raw.githubusercontent.com/datmt/toolbox/main/run-or-raise-gnome-fix/fix.sh | bash
```

All users (installs to `/usr/share`; a distro package may overwrite it, and an existing per-user copy takes precedence):

```sh
curl -fsSL https://raw.githubusercontent.com/datmt/toolbox/main/run-or-raise-gnome-fix/fix.sh | sudo bash
```

Then log out and back in (Wayland), and:

```sh
gnome-extensions enable run-or-raise@edvard.cz
gnome-extensions info run-or-raise@edvard.cz   # State: ACTIVE
```

Requires `curl`, `tar` and `glib-compile-schemas` (part of `glib2`).
