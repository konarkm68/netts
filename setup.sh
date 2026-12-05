#!/usr/bin/env bash
# One-shot setup for Linux / WSL (Debian/Ubuntu). Usage: bash setup.sh
set -euo pipefail
cd "$(dirname "$0")"

if command -v apt-get >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y python3-venv iputils-ping traceroute iproute2 iw
fi

python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"

echo
echo "Done. Start NetTS with:"
echo "  source .venv/bin/activate && netts --web"
