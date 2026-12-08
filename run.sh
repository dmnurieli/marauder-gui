#!/usr/bin/env bash
# Marauder localhost dashboard. Close any other serial session on the board
# first (the serial port is single-owner).
set -euo pipefail
cd "$(dirname "$0")"
PORT="${1:-/dev/cu.usbmodem01}"
BIN="./target/release/marauder-gui"
if [ ! -x "$BIN" ]; then
  echo "Missing $BIN — run: cargo build --release -p marauder-gui" >&2
  exit 1
fi
exec "$BIN" --port "$PORT" --baud 115200 --bind 127.0.0.1:7878 --log-dir captures
