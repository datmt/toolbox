# desktop-entry

Make an app downloaded as a plain binary or tarball show up in GNOME search.

## Usage

```sh
./create-search.sh /path/to/app-dir
```

Example, VS Code from the `.tar.gz` download:

```sh
./create-search.sh ~/bin/VSCode-linux-x64
```

The script searches the directory (two levels) for executables and (five levels)
for icons, best guess first. A path to the binary itself also works.

The script asks for name, comment, icon, terminal app (y/N), category and window
class. Press Enter to accept a default. Check the executable and icon lists, as
the first entry is a guess.

It writes `~/.local/share/applications/<binary>.desktop`, overwriting any
existing file with that name.

## Window class

If a running app shows a generic icon or a second dock entry, `StartupWMClass`
does not match the window. The default is read from a bundled `.desktop` file,
VS Code or JetBrains metadata, else guessed from the binary name. Find the real value:

- X11: `xprop WM_CLASS`, then click the window.
- Wayland: `Alt+F2`, `lg`, then open the **Windows** tab (`wmclass`).

Rerun the script with that value.

## Remove

```sh
rm ~/.local/share/applications/<binary>.desktop
```
