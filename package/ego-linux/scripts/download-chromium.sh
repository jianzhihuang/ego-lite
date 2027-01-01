#!/bin/sh
# Download a pinned Chrome for Testing headless shell from Google's official
# CDN and verify its SHA-256 before use. No other network source is trusted.
set -eu

VERSION="159.0.8154.112"
SHA256="698e182d4e1144476a76e1453057a7cd8b4a5532270ff8813942df620b02a802"
URL="https://storage.googleapis.com/chrome-for-testing-public/${VERSION}/linux64/chrome-headless-shell-linux64.zip"
DEST="${EGO_LINUX_CACHE:-$HOME/.cache/ego-linux}"

mkdir -p "$DEST"
chmod 700 "$DEST"
cd "$DEST"
TMPZIP=$(mktemp "$DEST/.shell.XXXXXX.zip")
trap 'rm -f "$TMPZIP"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 -o "$TMPZIP" "$URL"
echo "${SHA256}  $TMPZIP" | sha256sum -c -
python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall('.')" "$TMPZIP"
rm -f "$TMPZIP"
trap - EXIT
chmod +x chrome-headless-shell-linux64/chrome-headless-shell
./chrome-headless-shell-linux64/chrome-headless-shell --version
echo "Installed to $DEST/chrome-headless-shell-linux64/chrome-headless-shell"
