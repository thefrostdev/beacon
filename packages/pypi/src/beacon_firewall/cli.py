"""Command line for the beacon-firewall Python package."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from beacon_firewall import __version__

from .download import download_release, ensure_binary
from .locate import locate_binary
from .setup_agents import (
    hook_path,
    mcp_wrapper_path,
    setup_claude_code,
    setup_codex,
    setup_cursor,
)

CORE_COMMANDS = {
    "version",
    "demo",
    "eval-frozen",
    "check-jsonl",
    "verify-audit",
    "stream",
    "lock",
    "kill",
    "unkill",
    "kill-status",
    "kill-pin",
    "kill-service",
    "kill-watchdog",
    "kill-recover-net",
    "--help",
    "-h",
    "help",
    "--version",
    "-V",
}

HOOK_HOSTS = {"claude", "cursor", "codex", "gemini", "goose", "qwen"}


def help_text() -> str:
    return "\n".join(
        [
            "Beacon Firewall",
            "",
            "Usage:",
            "  beacon-firewall                 Show this help",
            "  beacon-firewall help            Show this help",
            "  beacon-firewall version         Print wrapper and engine versions",
            "  beacon-firewall which           Print the beacon-core path",
            "  beacon-firewall install         Download the official GitHub Release and verify SHA-256",
            "  beacon-firewall setup claude-code /path/to/project",
            "  beacon-firewall setup cursor /path/to/project",
            "  beacon-firewall setup codex",
            "  beacon-firewall hook <claude|cursor|codex|gemini|goose|qwen>",
            "  beacon-firewall mcp [--binary PATH] [--mode balanced] [--user-goal TEXT] -- <server command>",
            "  beacon-firewall demo            Pass through to beacon-core",
            "  beacon-firewall check-jsonl actions.jsonl --mode balanced",
            "  beacon-firewall lock generate tools-list.json --out beacon.lock",
            "",
            "The wrapper finds a local beacon-core binary, or downloads the matching",
            "official GitHub Release asset and checks it against SHA256SUMS.txt.",
            "After install, every check stays on this machine.",
            "",
            "Environment:",
            "  BEACON_CORE           Path to an existing beacon-core binary",
            "  BEACON_VERSION        Release version to download (default: this package version)",
            "  BEACON_INSTALL_DIR    Folder for downloaded binaries (default: ~/.beacon/bin)",
            "  BEACON_SKIP_DOWNLOAD  Set to 1 to disable downloads",
            "  BEACON_MODE           strict, balanced (default) or relaxed",
            "",
            "Guides: https://github.com/thefrostdev/beacon/tree/main/integrations",
        ]
    )


def run_inherit(command: list[str], env: dict | None = None) -> int:
    completed = subprocess.run(command, env=env or os.environ)
    return int(completed.returncode)


def print_setup_result(result: dict) -> None:
    print("Installed the Beacon hook for %s" % result["agent"])
    if result.get("hook"):
        print("  hook: %s" % result["hook"])
    if result.get("binary"):
        print("  binary: %s" % result["binary"])
    config = result.get("config")
    if config:
        if config["wrote"]:
            print("  wrote %s" % config["dest"])
        else:
            print("  left existing %s unchanged" % config["dest"])
            print("  merge the bundled hooks into that file yourself")


def with_binary(env: dict) -> Path:
    binary, installed = ensure_binary(env)
    if installed:
        sys.stderr.write(
            "Installed beacon-core %s to %s\n" % (installed["version"], installed["binary"])
        )
        sys.stderr.write("SHA-256 verified: %s\n" % installed["checksum"])
    return Path(binary)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    env = os.environ
    command = args[0] if args else None

    try:
        if not command or command in ("help", "--help", "-h"):
            print(help_text())
            return 0

        if command in ("version", "--version", "-V"):
            print("beacon-firewall %s" % __version__)
            binary = locate_binary(env)
            if not binary:
                print("beacon-core: not found")
                return 0
            return run_inherit([str(binary), "version"], env)

        if command == "which":
            binary = locate_binary(env)
            if not binary:
                sys.stderr.write("beacon-core was not found. Run: beacon-firewall install\n")
                return 1
            print(binary)
            return 0

        if command == "install":
            installed = download_release(env=env)
            print("Installed Beacon Firewall v%s" % installed["version"])
            print("  asset: %s" % installed["asset"])
            print("  SHA-256: %s" % installed["checksum"])
            print("  binary: %s" % installed["binary"])
            print("Next: beacon-firewall demo")
            return 0

        if command == "setup":
            agent = args[1] if len(args) > 1 else None
            binary = with_binary(env)
            if agent in ("claude-code", "claude"):
                print_setup_result(setup_claude_code(args[2] if len(args) > 2 else None, binary))
                return 0
            if agent == "cursor":
                print_setup_result(setup_cursor(args[2] if len(args) > 2 else None, binary))
                return 0
            if agent == "codex":
                print_setup_result(setup_codex(binary, env))
                return 0
            raise RuntimeError("Usage: beacon-firewall setup <claude-code|cursor|codex> [project]")

        if command == "hook":
            host = args[1] if len(args) > 1 else None
            if host not in HOOK_HOSTS:
                raise RuntimeError(
                    "Usage: beacon-firewall hook <claude|cursor|codex|gemini|goose|qwen>"
                )
            binary = with_binary(env)
            next_env = dict(env)
            next_env["BEACON_CORE"] = str(binary)
            return run_inherit([sys.executable, str(hook_path()), host] + args[2:], next_env)

        if command == "mcp":
            binary = with_binary(env)
            mcp_args = [sys.executable, str(mcp_wrapper_path()), "--binary", str(binary)] + args[1:]
            return run_inherit(mcp_args, env)

        if command == "run":
            binary = with_binary(env)
            return run_inherit([str(binary)] + args[1:], env)

        if command in CORE_COMMANDS:
            binary = with_binary(env)
            core_args = ["--help"] if command in ("help", "-h") else args
            return run_inherit([str(binary)] + core_args, env)

        raise RuntimeError("unknown command '%s'. Run: beacon-firewall help" % command)
    except RuntimeError as exc:
        sys.stderr.write("beacon-firewall: %s\n" % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
