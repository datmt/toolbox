#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
    echo "Usage: $0 /path/to/app-dir"
    exit 1
fi

# 1. Find the app root and its binary. A path to the binary itself also works.
TARGET=$(readlink -f "$1")
if [[ -d "$TARGET" ]]; then
    APP_ROOT="$TARGET"
    DIR_NAME=$(basename "$APP_ROOT")
    # Rank executables: name found in the directory name first, then shallowest.
    mapfile -t BINS < <(
        find "$APP_ROOT" -maxdepth 2 \( -type f -o -type l \) -executable \
            ! -name '*.so' ! -name '*.so.*' ! -name 'chrome-sandbox' ! -name '*crashpad*' \
            -printf '%d\t%p\n' 2>/dev/null \
        | while IFS=$'\t' read -r depth path; do
            stem=$(basename "$path"); stem="${stem%.*}"
            rank=1
            [[ "${DIR_NAME,,}" == *"${stem,,}"* ]] && rank=0
            printf '%s\t%s\t%s\n' "$rank" "$depth" "$path"
        done | sort -t$'\t' -k1,1n -k2,2n -k3 | cut -f3
    )
    if [ ${#BINS[@]} -eq 0 ]; then
        echo "Error: no executable found in '$1'."
        exit 1
    fi
    BIN_CHOICE=1
    if [ ${#BINS[@]} -gt 1 ]; then
        echo "Found executables:"
        for i in "${!BINS[@]}"; do
            echo "  [$((i+1))] ${BINS[$i]}"
        done
        read -rp "Select executable number [1]: " BIN_CHOICE
        BIN_CHOICE="${BIN_CHOICE:-1}"
    fi
    if ! [[ "$BIN_CHOICE" =~ ^[0-9]+$ ]] || [ "$BIN_CHOICE" -lt 1 ] || [ "$BIN_CHOICE" -gt ${#BINS[@]} ]; then
        echo "Error: invalid selection '$BIN_CHOICE'."
        exit 1
    fi
    BIN_PATH="${BINS[$((BIN_CHOICE-1))]}"
elif [[ -f "$TARGET" && -x "$TARGET" ]]; then
    BIN_PATH="$TARGET"
    APP_ROOT=$(dirname "$BIN_PATH")
    # If the binary sits inside a /bin folder, treat the parent folder as the app root
    [[ "$(basename "$APP_ROOT")" == "bin" ]] && APP_ROOT=$(dirname "$APP_ROOT")
else
    echo "Error: '$1' is not a directory or an executable file."
    exit 1
fi

BIN_NAME=$(basename "$BIN_PATH")
BIN_NAME="${BIN_NAME%.sh}"

echo "Probing '$APP_ROOT' for metadata and icons..."

# 2. Probe for Display Name
# Check if an existing .desktop file or package.json is bundled inside the folder
PROBED_NAME=""
BUNDLED_DESKTOP=$(find "$APP_ROOT" -maxdepth 3 -type f -name "*.desktop" 2>/dev/null | head -n 1 || true)
PKG_JSON=$(find "$APP_ROOT" -maxdepth 3 -type f -name "package.json" 2>/dev/null | head -n 1 || true)

if [[ -n "$BUNDLED_DESKTOP" ]]; then
    PROBED_NAME=$(grep -m1 '^Name=' "$BUNDLED_DESKTOP" | cut -d'=' -f2- || true)
elif [[ -n "$PKG_JSON" ]]; then
    PROBED_NAME=$(grep -m1 '"productName"\|"name"' "$PKG_JSON" | sed -E 's/.*: *"([^"]+)".*/\1/' || true)
fi

# Fallback: Capitalize the binary filename (e.g., "obsidian" -> "Obsidian")
if [[ -z "$PROBED_NAME" ]]; then
    PROBED_NAME="${BIN_NAME^}"
fi

# 3. Probe for Icons. Best first: named after the binary, then "icon"/"logo"; SVG, then biggest file.
mapfile -t FOUND_ICONS < <(
    find "$APP_ROOT" -maxdepth 5 -name node_modules -prune -o \
        -type f \( -iname "*.svg" -o -iname "*.png" \) -printf '%s\t%p\n' 2>/dev/null \
    | while IFS=$'\t' read -r size path; do
        file=$(basename "$path"); file="${file,,}"
        rank=3
        [[ "$file" == *icon* || "$file" == *logo* || "$file" == default[0-9]* ]] && rank=2
        [[ "$file" == *"${BIN_NAME,,}"* ]] && rank=1
        [[ "${file%.*}" == "${BIN_NAME,,}" ]] && rank=0
        vector=1
        [[ "$file" == *.svg ]] && vector=0
        printf '%s\t%s\t%s\t%s\n' "$rank" "$vector" "$size" "$path"
    done | sort -t$'\t' -k1,1n -k2,2n -k3,3nr | cut -f4 | awk 'NR <= 15'
)

# 4. Interactive User Prompts
echo ""
read -rp "Application Name [$PROBED_NAME]: " INPUT_NAME
APP_NAME="${INPUT_NAME:-$PROBED_NAME}"

read -rp "Description / Comment [Launch $APP_NAME]: " INPUT_COMMENT
APP_COMMENT="${INPUT_COMMENT:-Launch $APP_NAME}"

# Icon Selection
SELECTED_ICON=""
if [ ${#FOUND_ICONS[@]} -gt 0 ]; then
    echo ""
    echo "Found candidate icons:"
    for i in "${!FOUND_ICONS[@]}"; do
        echo "  [$((i+1))] ${FOUND_ICONS[$i]}"
    done
    echo "  [0] Enter custom path or system theme icon name"
    read -rp "Select icon number [1]: " ICON_CHOICE
    ICON_CHOICE="${ICON_CHOICE:-1}"

    if [[ "$ICON_CHOICE" =~ ^[0-9]+$ ]] && [ "$ICON_CHOICE" -ge 1 ] && [ "$ICON_CHOICE" -le ${#FOUND_ICONS[@]} ]; then
        SELECTED_ICON="${FOUND_ICONS[$((ICON_CHOICE-1))]}"
    fi
fi

if [[ -z "$SELECTED_ICON" ]]; then
    read -rp "Icon path or theme name [$BIN_NAME]: " INPUT_ICON
    SELECTED_ICON="${INPUT_ICON:-$BIN_NAME}"
fi

# Terminal vs GUI check
read -rp "Is this a terminal/CLI-only app? (y/N): " IS_TERM
if [[ "${IS_TERM,,}" == "y" ]]; then
    TERMINAL_BOOL="true"
else
    TERMINAL_BOOL="false"
fi

# Category prompt
read -rp "Category (Utility, Development, Network, Graphics, Office) [Utility]: " INPUT_CAT
APP_CAT="${INPUT_CAT:-Utility}"

# Window class: must match the running window, or GNOME shows a second, generic dock icon.
# Order: bundled .desktop, VS Code product.json, JetBrains product-info.json, capitalized binary name.
PROBED_WMCLASS=""
if [[ -n "$BUNDLED_DESKTOP" ]]; then
    PROBED_WMCLASS=$(grep -m1 '^StartupWMClass=' "$BUNDLED_DESKTOP" | cut -d'=' -f2- || true)
fi
PRODUCT_JSON="$APP_ROOT/resources/app/product.json"
if [[ -z "$PROBED_WMCLASS" && -f "$PRODUCT_JSON" ]]; then
    PROBED_WMCLASS=$(grep -m1 '"nameShort"' "$PRODUCT_JSON" | sed -E 's/.*: *"([^"]+)".*/\1/' || true)
fi
# JetBrains IDEs declare it in product-info.json
if [[ -z "$PROBED_WMCLASS" && -f "$APP_ROOT/product-info.json" ]]; then
    PROBED_WMCLASS=$(grep -m1 '"startupWmClass"' "$APP_ROOT/product-info.json" | sed -E 's/.*: *"([^"]+)".*/\1/' || true)
fi
PROBED_WMCLASS="${PROBED_WMCLASS:-${BIN_NAME^}}"
read -rp "Window class (StartupWMClass) [$PROBED_WMCLASS]: " INPUT_WMCLASS
APP_WMCLASS="${INPUT_WMCLASS:-$PROBED_WMCLASS}"

# 5. Generate the .desktop file
SAFE_FILENAME=$(echo "$BIN_NAME" | tr -cd '[:alnum:]._-')
DESKTOP_DIR="$HOME/.local/share/applications"
DESKTOP_FILE="$DESKTOP_DIR/${SAFE_FILENAME}.desktop"

mkdir -p "$DESKTOP_DIR"

cat <<EOF > "$DESKTOP_FILE"
[Desktop Entry]
Name=$APP_NAME
Comment=$APP_COMMENT
Exec="$BIN_PATH" %U
Icon=$SELECTED_ICON
Terminal=$TERMINAL_BOOL
Type=Application
Categories=$APP_CAT;
StartupWMClass=$APP_WMCLASS
EOF

# 6. Refresh Desktop Database
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DESKTOP_DIR"
fi

echo ""
echo "Successfully created: $DESKTOP_FILE"
