# toolbox

Small tools and utilities.

| Folder | What it is |
| --- | --- |
| [`termux/`](termux/) | One-line Termux setup: Nerd Font, neovim, ssh |
| [`osui/`](osui/) | Local web UI for [OpenSnitch](https://github.com/evilsocket/opensnitch) |
| [`datmt-sweep/`](datmt-sweep/) | Terminal tool for cleaning a Linux box and finding battery drains |
| [`run-or-raise-gnome-fix/`](run-or-raise-gnome-fix/) | Patch run-or-raise GNOME extension for GNOME 51 |
| [`ble-hid-fix/`](ble-hid-fix/) | Fix BLE mouse/keyboard paired but not working (`uhid` / kernel upgrade) |
| [`singbox/`](singbox/) | Route chosen domains (GitHub, Claude, OpenAI...) through an SSH gateway with sing-box |
| [`desktop-entry/`](desktop-entry/) | Make a downloaded app binary (VS Code tarball...) searchable in GNOME |

## Termux quick start

```sh
curl -fsSL https://raw.githubusercontent.com/datmt/toolbox/main/termux/setup.sh | bash
```

See [`termux/README.md`](termux/README.md) for options.
