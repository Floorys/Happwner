#!/usr/bin/env bash
# Installation script for Happwner Linux Client (Arch / CachyOS / Fedora / Debian / Ubuntu)
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/192x192/apps"
PIXMAP_DIR="${HOME}/.local/share/pixmaps"
LIB_DIR="${HOME}/.local/lib/happwner"

echo "=== Installing Happwner Linux Client ==="

# Build release if not built
if [ ! -f "${DIR}/core/target/release/hpwnr" ]; then
    echo "Building core on Rust..."
    (cd "${DIR}/core" && cargo build --release)
fi

mkdir -p "${BIN_DIR}"
mkdir -p "${APP_DIR}"
mkdir -p "${ICON_DIR}"
mkdir -p "${PIXMAP_DIR}"
mkdir -p "${LIB_DIR}"

# 1. Install CLI binary
echo "Installing CLI binary to ${BIN_DIR}/hpwnr & ${BIN_DIR}/happwner..."
cp "${DIR}/core/target/release/hpwnr" "${BIN_DIR}/hpwnr"
chmod +x "${BIN_DIR}/hpwnr"
ln -sf "${BIN_DIR}/hpwnr" "${BIN_DIR}/happwner"

# 2. Install GUI app files
echo "Installing GUI application to ${LIB_DIR}..."
cp "${DIR}/gui/app.py" "${LIB_DIR}/app.py"
cp "${DIR}/gui/style.css" "${LIB_DIR}/style.css"
chmod +x "${LIB_DIR}/app.py"

# Launcher wrapper in bin
cat << 'EOF' > "${BIN_DIR}/happwner-gui"
#!/usr/bin/env bash
export HPWNR_BIN="${HOME}/.local/bin/hpwnr"
exec python3 "${HOME}/.local/lib/happwner/app.py" "$@"
EOF
chmod +x "${BIN_DIR}/happwner-gui"

# 3. Install Icons
echo "Installing icon..."
if [ -f "${DIR}/assets/happwner.png" ]; then
    cp "${DIR}/assets/happwner.png" "${ICON_DIR}/happwner.png"
    cp "${DIR}/assets/happwner.png" "${PIXMAP_DIR}/happwner.png"
fi

# 4. Install Desktop file
echo "Installing desktop shortcut..."
cp "${DIR}/happwner.desktop" "${APP_DIR}/happwner.desktop"
sed -i "s|Exec=happwner-gui|Exec=${BIN_DIR}/happwner-gui|g" "${APP_DIR}/happwner.desktop"

if command -v update-desktop-database &> /dev/null; then
    update-desktop-database "${APP_DIR}" 2>/dev/null || true
fi

if command -v xdg-mime &> /dev/null; then
    echo "Registering URL scheme handlers (happ://, v2raytun://, incy://, happwner://)..."
    xdg-mime default happwner.desktop x-scheme-handler/happ 2>/dev/null || true
    xdg-mime default happwner.desktop x-scheme-handler/v2raytun 2>/dev/null || true
    xdg-mime default happwner.desktop x-scheme-handler/incy 2>/dev/null || true
    xdg-mime default happwner.desktop x-scheme-handler/happwner 2>/dev/null || true
fi

echo ""
echo "=== Installation Finished Successfully! ==="
echo "You can now run:"
echo "  • GUI application: 'happwner-gui' (or launch 'Happwner' from application menu)"
echo "  • CLI tool:        'happwner --help' or 'hpwnr --help'"
echo ""
echo "Make sure ${BIN_DIR} is in your PATH."
