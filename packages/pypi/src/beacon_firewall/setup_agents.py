"""Install the MIT agent hooks bundled from integrations/."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .paths import data_dir, home_dir
from .platform_info import binary_name, detect_platform


def hook_source() -> Path:
    info = detect_platform()
    name = "beacon_hook.ps1" if info["os_name"] == "windows" else "beacon_hook.py"
    return data_dir() / "hooks" / name


def config_name(agent: str) -> str:
    windows = detect_platform()["os_name"] == "windows"
    if agent == "claude-code":
        return "settings.windows.json" if windows else "settings.json"
    return "hooks.windows.json" if windows else "hooks.json"


def copy_file(src: Path, dest: Path, mode: int | None = None) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    if mode is not None and os.name != "nt":
        dest.chmod(mode)


def write_if_missing(src: Path, dest: Path) -> dict:
    if dest.exists():
        return {"wrote": False, "dest": dest}
    copy_file(src, dest, 0o644)
    return {"wrote": True, "dest": dest}


def copy_hook(dest_dir: Path) -> Path:
    src = hook_source()
    dest = dest_dir / src.name
    copy_file(src, dest, 0o755)
    return dest


def copy_binary_if_present(binary: Path | None, dest_dir: Path) -> Path | None:
    if binary is None:
        return None
    dest = dest_dir / binary_name()
    copy_file(Path(binary), dest, 0o755)
    return dest


def setup_claude_code(project_dir: str | None, binary: Path | None) -> dict:
    if not project_dir:
        raise RuntimeError("Usage: beacon-firewall setup claude-code /path/to/project")
    project = Path(project_dir).resolve()
    hooks = project / ".claude" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = copy_hook(hooks)
    copied = copy_binary_if_present(binary, hooks)
    config = write_if_missing(
        data_dir() / "claude-code" / config_name("claude-code"),
        project / ".claude" / "settings.json",
    )
    return {"agent": "claude-code", "project": project, "hook": hook, "binary": copied, "config": config}


def setup_cursor(project_dir: str | None, binary: Path | None) -> dict:
    if not project_dir:
        raise RuntimeError("Usage: beacon-firewall setup cursor /path/to/project")
    project = Path(project_dir).resolve()
    hooks = project / ".cursor" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = copy_hook(hooks)
    copied = copy_binary_if_present(binary, hooks)
    config = write_if_missing(
        data_dir() / "cursor" / config_name("cursor"),
        project / ".cursor" / "hooks.json",
    )
    return {"agent": "cursor", "project": project, "hook": hook, "binary": copied, "config": config}


def setup_codex(binary: Path | None, env: dict | None = None) -> dict:
    runtime = env if env is not None else os.environ
    dest = Path(runtime.get("CODEX_HOME") or (home_dir() / ".codex"))
    hooks = dest / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = copy_hook(hooks)
    copied = copy_binary_if_present(binary, hooks)
    config = write_if_missing(
        data_dir() / "codex" / config_name("codex"),
        dest / "hooks.json",
    )
    return {"agent": "codex", "dest": dest, "hook": hook, "binary": copied, "config": config}


def mcp_wrapper_path() -> Path:
    return data_dir() / "mcp-wrapper" / "beacon_mcp_wrapper.py"


def hook_path() -> Path:
    return hook_source()
