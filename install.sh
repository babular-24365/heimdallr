#!/usr/bin/env bash
# Run as the owner of the Ragnar checkout. Only service operations need sudo.
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "Install Python 3.7 or newer first." >&2; exit 1; }
exec python3 -B tools/install_heimdallr.py "$@"
