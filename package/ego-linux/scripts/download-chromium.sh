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
TMPDIR=$(mktemp -d "$DEST/.extract.XXXXXX")
trap 'rm -rf "$TMPZIP" "$TMPDIR"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 -o "$TMPZIP" "$URL"
echo "${SHA256}  $TMPZIP" | sha256sum -c -
python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$TMPZIP" "$TMPDIR"
chmod +x "$TMPDIR/chrome-headless-shell-linux64/chrome-headless-shell"
rm -rf "$DEST/chrome-headless-shell-linux64"
mv "$TMPDIR/chrome-headless-shell-linux64" "$DEST/chrome-headless-shell-linux64"
rm -rf "$TMPZIP" "$TMPDIR"
trap - EXIT
./chrome-headless-shell-linux64/chrome-headless-shell --version
echo "Installed to $DEST/chrome-headless-shell-linux64/chrome-headless-shell"
