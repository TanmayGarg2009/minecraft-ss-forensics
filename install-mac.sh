#!/bin/sh
set -eu

REPO="TanmayGarg2009/minecraft-ss-forensics"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAUNCHER="$SCRIPT_DIR/MinecraftSsLauncher.command"

if [ ! -f "$LAUNCHER" ]; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  LAUNCHER="$TMP_DIR/MinecraftSsLauncher.command"
  curl -fsSL "https://raw.githubusercontent.com/${REPO}/master/MinecraftSsLauncher.command" -o "$LAUNCHER"
  chmod +x "$LAUNCHER"
fi

exec sh "$LAUNCHER" "$@"
