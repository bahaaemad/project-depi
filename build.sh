#!/usr/bin/env bash
set -e
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$BASE_DIR/install.sh"
exec "$BASE_DIR/install.sh" "$@"
