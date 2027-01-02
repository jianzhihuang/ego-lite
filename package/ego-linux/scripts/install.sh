#!/bin/sh
# Link the Linux host CLI into ~/.local/bin. Does not download anything,
# does not import any browser profile, and does not register a service.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN_DIR="${EGO_LINUX_BIN_DIR:-$HOME/.local/bin}"

command -v node >/dev/null 2>&1 || { echo "node >= 22 is required" >&2; exit 1; }
NODE_MAJOR=$(node -p "process.versions.node.split('.')[0]")
[ "$NODE_MAJOR" -ge 22 ] || { echo "node >= 22 is required (found $(node --version))" >&2; exit 1; }

mkdir -p "$BIN_DIR"
ln -sf "$HERE/bin/ego-browser.mjs" "$BIN_DIR/ego-browser"
chmod +x "$HERE/bin/ego-browser.mjs"
"$BIN_DIR/ego-browser" --version
echo "Linked $BIN_DIR/ego-browser -> $HERE/bin/ego-browser.mjs"
echo "Chromium: set EGO_CHROMIUM_BIN, install chromium/google-chrome, or run scripts/download-chromium.sh"
