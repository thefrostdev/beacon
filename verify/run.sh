#!/usr/bin/env bash
# One-command verification for Beacon Firewall v0.18.0.
#   ./run.sh            full check (small public samples + full MCPTox sealed holdout)
#   ./run.sh --quick    small public samples only
set -euo pipefail
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) ;;
  *) echo "Note: the Beacon binary is Linux x86_64; this host is $(uname -s)-$(uname -m)." >&2 ;;
esac
exec python3 verify.py "$@"
