"""Map this machine to official Beacon Firewall release assets."""

from __future__ import annotations

import platform
import sys


def detect_platform(system: str | None = None, machine: str | None = None) -> dict:
    sys_name = (system or platform.system()).lower()
    arch = (machine or platform.machine()).lower()

    if sys_name.startswith("linux"):
        os_name = "linux"
    elif sys_name in ("darwin", "macos"):
        os_name = "macos"
    elif sys_name in ("windows", "win32"):
        os_name = "windows"
    else:
        raise RuntimeError(
            "unsupported system '%s'. Beacon Firewall ships Linux, macOS and Windows builds."
            % (system or platform.system())
        )

    if arch in ("x86_64", "amd64", "x64"):
        cpu = "x86_64"
    elif arch in ("aarch64", "arm64"):
        cpu = "aarch64"
    else:
        raise RuntimeError(
            "unsupported CPU '%s'. Beacon Firewall ships x86_64 and ARM64 (aarch64) builds."
            % (machine or platform.machine())
        )

    if os_name == "windows" and cpu != "x86_64":
        raise RuntimeError("Windows builds are published for x86_64.")

    return {
        "os_name": os_name,
        "cpu": cpu,
        "plat": os_name + "-" + cpu,
        "exe": ".exe" if os_name == "windows" else "",
        "archive_ext": ".zip" if os_name == "windows" else ".tar.gz",
    }


def binary_name(info: dict | None = None) -> str:
    details = info or detect_platform()
    return "beacon-core" + details["exe"]


def release_asset_name(version: str, info: dict | None = None) -> str:
    details = info or detect_platform()
    return "beacon-v%s-%s%s" % (version, details["plat"], details["archive_ext"])


def bare_asset_name(version: str, info: dict | None = None) -> str | None:
    details = info or detect_platform()
    if details["os_name"] == "windows":
        return None
    return "beacon-core-v%s-%s" % (version, details["plat"])


def is_windows() -> bool:
    return sys.platform == "win32"
