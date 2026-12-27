#!/usr/bin/env bash
# Entry point for the Beacon AI Agent Firewall GitHub Action.
# Runs beacon-core from the public container image and writes the Action outputs.
set -uo pipefail

image="${BEACON_IMAGE:-ghcr.io/thefrostdev/beacon:v0.19.3}"
input_file="${BEACON_INPUT_FILE:-}"
command="${BEACON_COMMAND:-}"
mode="${BEACON_MODE:-}"
extra="${BEACON_ARGS:-}"
fail_on_hold="${BEACON_FAIL_ON_HOLD:-true}"
format="${BEACON_FORMAT:-}"
sarif_file="${BEACON_SARIF_FILE:-}"
upload_sarif="${BEACON_UPLOAD_SARIF:-false}"

workspace="${GITHUB_WORKSPACE:-$PWD}"
report_dir="${RUNNER_TEMP:-/tmp}"
report="${report_dir}/beacon-action-report.txt"

set_output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"
  fi
}

die() {
  echo "::error::$1"
  set_output exit-code 1
  set_output result error
  set_output held-count 0
  set_output report-file "$report"
  set_output sarif-file ""
  exit 1
}

cmd=()
scan=false
want_sarif=false
sarif_host=""
sarif_container=""

if [ -n "$input_file" ]; then
  if [ -n "$command" ] && [ "$command" != "check-jsonl" ]; then
    die "Set either input-file or command, not both (command was '$command')."
  fi
  # Accept an absolute path on the runner and turn it into a path inside the container.
  case "$input_file" in
    "$workspace"/*) input_file="${input_file#"$workspace"/}" ;;
  esac
  [ -f "$workspace/$input_file" ] || die "input-file '$input_file' was not found in the repository checkout."
  cmd=(check-jsonl "$input_file")
  scan=true
else
  [ -n "$command" ] || command="version"
  case "$command" in
    version|--version|help|--help|-h|demo)
      cmd=("$command")
      ;;
    check-jsonl)
      die "command check-jsonl needs input-file."
      ;;
    *)
      die "Unsupported command '$command'. Use version, --help, demo, or set input-file to scan a JSONL file."
      ;;
  esac
fi

if [ -n "$format" ]; then
  case "$format" in
    json|sarif) ;;
    *) die "Unknown format '$format'. Use json or sarif." ;;
  esac
  if [ "$scan" != true ]; then
    die "format only applies when scanning an input-file."
  fi
fi

if [ -n "$mode" ]; then
  case "$mode" in
    strict|balanced|relaxed) ;;
    *) die "Unknown mode '$mode'. Use strict, balanced or relaxed." ;;
  esac
  if [ "$scan" = true ] || [ "$command" = "demo" ]; then
    cmd+=(--mode "$mode")
  else
    die "mode only applies when scanning an input-file or running demo."
  fi
fi

if [ "$scan" = true ]; then
  if [ "$format" = "sarif" ] || [ -n "$sarif_file" ] || [ "$upload_sarif" = "true" ]; then
    want_sarif=true
    if [ -z "$sarif_file" ]; then
      sarif_file="beacon.sarif"
    fi
    case "$sarif_file" in
      "$workspace"/*)
        sarif_host="$sarif_file"
        sarif_container="/github/workspace/${sarif_file#"$workspace"/}"
        ;;
      /*)
        die "sarif-file must be a path inside the repository checkout."
        ;;
      *)
        sarif_host="$workspace/$sarif_file"
        sarif_container="/github/workspace/$sarif_file"
        ;;
    esac
    mkdir -p "$(dirname "$sarif_host")"
    cmd+=(--sarif-out "$sarif_container")
  fi
elif [ -n "$sarif_file" ] || [ "$upload_sarif" = "true" ]; then
  die "sarif-file and upload-sarif only apply when scanning an input-file."
fi

if [ -n "$extra" ]; then
  # Split on spaces only. No globbing.
  set -f
  read -r -a extra_args <<< "$extra"
  set +f
  cmd+=("${extra_args[@]}")
fi

if ! command -v docker > /dev/null 2>&1; then
  die "Docker is not available on this runner. The Beacon Action needs a Linux runner with Docker."
fi

echo "Running: docker run --rm $image ${cmd[*]}"
docker run --rm \
  -v "$workspace:/github/workspace" \
  -w /github/workspace \
  "$image" "${cmd[@]}" 2>&1 | tee "$report"
code="${PIPESTATUS[0]}"

held=0
if [ "$scan" = true ]; then
  held=$(grep -c -E '"verdict":"(HOLD|BLOCK)"' "$report" || true)
fi

if [ "$want_sarif" = true ]; then
  if [ ! -f "$sarif_host" ]; then
    die "SARIF file '$sarif_host' was not written."
  fi
fi

case "$code" in
  0) if [ "$scan" = true ]; then result=allowed; else result=ok; fi ;;
  2) result=held ;;
  *) result=error ;;
esac

set_output exit-code "$code"
set_output result "$result"
set_output held-count "$held"
set_output report-file "$report"
if [ "$want_sarif" = true ]; then
  set_output sarif-file "$sarif_host"
else
  set_output sarif-file ""
fi

echo "Beacon result: $result (exit code $code, held or blocked: $held)"
if [ "$want_sarif" = true ]; then
  echo "Beacon SARIF file: $sarif_host"
fi

if [ "$code" -eq 2 ] && [ "$scan" = true ]; then
  if [ "$fail_on_hold" = "false" ]; then
    echo "::warning::Beacon held or blocked $held action(s). fail-on-hold is false, so the step continues."
    exit 0
  fi
  echo "::error::Beacon held or blocked $held action(s). See the report above."
  exit 2
fi

exit "$code"
