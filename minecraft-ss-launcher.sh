#!/bin/sh
set -eu

REPO="TanmayGarg2009/minecraft-ss-forensics"
BASE_URL="https://github.com/${REPO}/releases/latest/download"
ASSET="MinecraftSsForensics-v5.3.0-linux-x64"

DEST_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/MinecraftSsForensics"
mkdir -p "$DEST_DIR"
BIN_PATH="$DEST_DIR/MinecraftSsForensics"
TMP_PATH="$BIN_PATH.download"

echo "========================================================================"
echo "  Minecraft SS Forensics - Verified Linux Launcher v5.3.0"
echo "========================================================================"
echo "[1/4] Fetching SHA-256 manifest..."
MANIFEST="$(curl -fsSL "$BASE_URL/checksums.txt" || curl -fsSL "$BASE_URL/checksums.sha256")"
EXPECTED="$(printf '%s\n' "$MANIFEST" | awk -v a="$ASSET" '$2 == a || $2 == "*" a { print tolower($1); exit }')"
if [ -z "$EXPECTED" ]; then
  echo "[ERROR] Missing SHA-256 entry for $ASSET in published manifest." >&2
  exit 1
fi
echo "      Expected: $EXPECTED"

echo "[2/4] Downloading $ASSET..."
curl -fL --progress-bar "$BASE_URL/$ASSET" -o "$TMP_PATH"

echo "[3/4] Verifying SHA-256 integrity..."
ACTUAL="$(sha256sum "$TMP_PATH" | awk '{ print tolower($1) }')"
echo "      Actual:   $ACTUAL"
if [ "$ACTUAL" != "$EXPECTED" ]; then
  rm -f "$TMP_PATH"
  echo "[ERROR] SHA-256 mismatch! File deleted and will NOT be executed." >&2
  exit 2
fi

mv -f "$TMP_PATH" "$BIN_PATH"
chmod +x "$BIN_PATH"

echo "[4/4] Starting read-only forensic scan..."
exec "$BIN_PATH" "$@"
