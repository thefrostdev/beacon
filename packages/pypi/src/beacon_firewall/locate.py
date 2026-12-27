"""Find a local beacon-core binary."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .paths import default_install_dir, home_dir
from .platform_info import binary_name, detect_platform, is_windows


def is_executable(path: Path) -> bool:
    if not path.is_file():
        return False
    if is_windows():
        return True
    return os.access(path, os.X_OK)


def path_candidates(env: dict | None = None) -> list[Path]:
    runtime = env if env is not None else os.environ
    info = detect_platform()
    name = binary_name(info)
    home = home_dir()
    out: list[Path] = []

    explicit = runtime.get("BEACON_CORE")
    if explicit:
        out.append(Path(explicit))

    which = shutil.which(name, path=runtime.get("PATH"))
    if which:
        out.append(Path(which))

    out.append(default_install_dir(runtime) / name)
    out.append(home / ".beacon" / name)
    out.append(home / ".local" / "bin" / name)

    if info["os_name"] == "windows":
        local_app = runtime.get("LOCALAPPDATA")
        if local_app:
            out.append(Path(local_app) / "Beacon" / name)

    cwd = Path.cwd()
    out.append(cwd / "target" / "release" / name)
    out.append(cwd / name)
    return out


def locate_binary(env: dict | None = None) -> Path | None:
    seen: set[Path] = set()
    for candidate in path_candidates(env):
        resolved = candidate.expanduser().resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if is_executable(resolved):
            return resolved
    return None
