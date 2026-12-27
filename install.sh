#!/usr/bin/env sh
# Beacon Firewall one-line installer for Linux and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/thefrostdev/beacon/main/install.sh | sh
#
# Downloads a GitHub Release archive for this machine, checks its SHA-256
# against SHA256SUMS.txt, and installs beacon-core into ~/.local/bin.
#
# Optional settings:
#   BEACON_INSTALL_DIR=/some/dir   install into this folder instead of ~/.local/bin
#   BEACON_VERSION=v0.19.4         install a specific release instead of the latest
#   --version v0.19.4              same as BEACON_VERSION

set -eu

REPO="thefrostdev/beacon"
RELEASES="https://github.com/${REPO}/releases"

say() { printf '%s\n' "$*"; }
fail() { printf 'Beacon installer: %s\n' "$*" >&2; exit 1; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "please install $1 first."
}

fetch() {
  # fetch URL OUTPUT
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    fail "please install curl or wget first."
  fi
}

resolve_latest_tag() {
  latest_url=""
  if command -v curl >/dev/null 2>&1; then
    latest_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "${RELEASES}/latest")" || latest_url=""
  elif command -v wget >/dev/null 2>&1; then
    latest_url="$(wget -q -O /dev/null --server-response "${RELEASES}/latest" 2>&1 | awk 'tolower($1) == "location:" { url=$2 } END { if (url != "") print url }')" || latest_url=""
  else
    fail "please install curl or wget first."
  fi

  tag=""
  case "$latest_url" in
    */releases/tag/*)
      tag="${latest_url##*/}"
      tag="${tag%%\?*}"
      tag="${tag%%\#*}"
      ;;
  esac

  if [ -z "$tag" ]; then
    api="https://api.github.com/repos/${REPO}/releases/latest"
    if command -v curl >/dev/null 2>&1; then
      json="$(curl -fsSL --retry 3 -H "Accept: application/vnd.github+json" "$api")" || fail "could not resolve the latest GitHub Release."
    else
      json="$(wget -q -O - "$api")" || fail "could not resolve the latest GitHub Release."
    fi
    tag="$(printf '%s' "$json" | tr ',' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  fi

  [ -n "$tag" ] || fail "could not resolve the latest GitHub Release tag."
  printf '%s\n' "$tag"
}

normalize_tag() {
  case "$1" in
    "") fail "release version is empty." ;;
    v*) printf '%s\n' "$1" ;;
    *) printf 'v%s\n' "$1" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print tolower($1) }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print tolower($1) }'
  else
    fail "need sha256sum or shasum to verify the download."
  fi
}

requested_version="${BEACON_VERSION:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || fail "--version needs a release tag such as v0.19.4."
      requested_version="$2"
      shift 2
      ;;
    --version=*)
      requested_version="${1#--version=}"
      shift
      ;;
    -h|--help)
      say "Usage: install.sh [--version v0.19.4]"
      say "Environment: BEACON_VERSION, BEACON_INSTALL_DIR"
      exit 0
      ;;
    *)
      fail "unknown argument '$1'. Use --version v0.19.4 or set BEACON_VERSION."
      ;;
  esac
done

os="$(uname -s 2>/dev/null || echo unknown)"
arch="$(uname -m 2>/dev/null || echo unknown)"

case "$os" in
  Linux) os_name="linux" ;;
  Darwin) os_name="macos" ;;
  *)
    fail "unsupported system '${os}'. Beacon Firewall ships Linux and macOS builds for this installer. Windows users should run install.ps1. See ${RELEASES}/latest"
    ;;
esac

case "$arch" in
  x86_64|amd64) cpu="x86_64" ;;
  aarch64|arm64) cpu="aarch64" ;;
  *) fail "unsupported CPU '${arch}'. Beacon Firewall ships x86_64 and ARM64 (aarch64) builds." ;;
esac
plat="${os_name}-${cpu}"

if [ -n "${BEACON_INSTALL_DIR:-}" ]; then
  install_dir="$BEACON_INSTALL_DIR"
else
  [ -n "${HOME:-}" ] || fail "HOME is not set. Set BEACON_INSTALL_DIR to choose an install folder."
  install_dir="${HOME}/.local/bin"
fi

if [ -n "$requested_version" ]; then
  tag="$(normalize_tag "$requested_version")"
else
  say "Resolving the latest Beacon Firewall release..."
  tag="$(resolve_latest_tag)"
fi

asset="beacon-${tag}-${plat}.tar.gz"
base="${RELEASES}/download/${tag}"
need_cmd tar
need_cmd awk
need_cmd mktemp

tmp="$(mktemp -d 2>/dev/null || mktemp -d -t beacon)"
trap 'rm -rf "$tmp"' EXIT INT TERM HUP

say "Downloading ${asset} from Beacon Firewall ${tag}..."
fetch "${base}/${asset}" "${tmp}/${asset}" || fail "download failed: ${base}/${asset}"
fetch "${base}/SHA256SUMS.txt" "${tmp}/SHA256SUMS.txt" || fail "download failed: ${base}/SHA256SUMS.txt"

expected="$(awk -v f="$asset" '{ name=$2; sub(/^\*/, "", name); if (name == f) { print tolower($1); exit } }' "${tmp}/SHA256SUMS.txt")"
[ -n "$expected" ] || fail "SHA256SUMS.txt has no entry for ${asset}."

actual="$(sha256_file "${tmp}/${asset}")"
if [ "$actual" != "$expected" ]; then
  fail "checksum mismatch for ${asset}. Expected ${expected}, got ${actual}. Nothing was installed."
fi
say "SHA-256 verified: ${actual}"

mkdir -p "${tmp}/unpack"
tar -xzf "${tmp}/${asset}" -C "${tmp}/unpack" || fail "could not unpack ${asset}."

core_src="${tmp}/unpack/beacon-${tag}-${plat}/beacon-core"
if [ ! -f "$core_src" ]; then
  core_src="$(find "${tmp}/unpack" -type f -name beacon-core | head -n 1)"
fi
[ -n "${core_src:-}" ] && [ -f "$core_src" ] || fail "beacon-core was not found inside ${asset}."

mkdir -p "$install_dir" || fail "could not create ${install_dir}."
cp "$core_src" "${install_dir}/beacon-core" || fail "could not write ${install_dir}/beacon-core."
chmod 755 "${install_dir}/beacon-core"

app_src="${tmp}/unpack/beacon-${tag}-${plat}/beacon-app"
if [ ! -f "$app_src" ]; then
  app_src="$(find "${tmp}/unpack" -type f -name beacon-app | head -n 1)"
fi
if [ -n "${app_src:-}" ] && [ -f "$app_src" ]; then
  cp "$app_src" "${install_dir}/beacon-app" || fail "could not write ${install_dir}/beacon-app."
  chmod 755 "${install_dir}/beacon-app"
fi

say ""
say "Installed Beacon Firewall ${tag} to ${install_dir}"
"${install_dir}/beacon-core" --version || fail "the installed beacon-core did not run on this machine."

case ":${PATH:-}:" in
  *":${install_dir}:"*) on_path=yes ;;
  *) on_path=no ;;
esac

say ""
if [ "$on_path" = "yes" ]; then
  say "Next, run:"
  say "  beacon-core demo"
else
  say "${install_dir} is not on your PATH yet. Next, run:"
  say "  \"${install_dir}/beacon-core\" demo"
  say ""
  say "To use plain \"beacon-core\" later, add this line to your shell profile:"
  say "  export PATH=\"${install_dir}:\$PATH\""
fi
