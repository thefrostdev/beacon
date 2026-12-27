"""Package data and home-folder helpers."""

from __future__ import annotations

import os
from pathlib import Path


def package_root() -> Path:
    return Path(__file__).resolve().parent


def data_dir() -> Path:
    return package_root() / "data"


def home_dir() -> Path:
    return Path.home()


def default_install_dir(env: dict | None = None) -> Path:
    runtime = env if env is not None else os.environ
    override = runtime.get("BEACON_INSTALL_DIR")
    if override:
        return Path(override)
    return home_dir() / ".beacon" / "bin"
