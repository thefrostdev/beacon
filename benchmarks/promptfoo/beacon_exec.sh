#!/usr/bin/env bash
# promptfoo exec provider. Forwards prompt, options and context to the Python adapter.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$HERE/beacon_provider.py" "$@"
