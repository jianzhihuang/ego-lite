#!/bin/sh
# Download a pinned Chrome for Testing headless shell from Google's official
# CDN and verify its SHA-256 before use. No other network source is trusted.
set -eu

VERSION="159.0.8154.112"
SHA256="698e182d4e1144476a76e1453057a7cd8b4a5532270ff8813942df620b02a802"
URL="https://storage.googleapis.com/chrome-for-testing-public/${VERSION}/linux64/chrome-headless-shell-linux64.zip"
DEST="${EGO_LINUX_CACHE:-$HOME/.cache/ego-linux}"

mkdir -p "$DEST"
cd "$DEST"
curl -fsSL -o shell.zip "$URL"
echo "${SHA256}  shell.zip" | sha256sum -c -
python3 -c "import zipfile; zipfile.ZipFile('shell.zip').extractall('.')"
chmod +x chrome-headless-shell-linux64/chrome-headless-shell
./chrome-headless-shell-linux64/chrome-headless-shell --version
echo "Installed to $DEST/chrome-headless-shell-linux64/chrome-headless-shell"
