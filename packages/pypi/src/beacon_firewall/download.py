"""Download and verify an official Beacon Firewall GitHub Release asset."""

from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from beacon_firewall import __version__

from .checksum import expected_checksum, verify_file_checksum
from .locate import locate_binary
from .paths import default_install_dir, home_dir
from .platform_info import bare_asset_name, binary_name, detect_platform, release_asset_name

REPO = "thefrostdev/beacon"
USER_AGENT = "beacon-firewall-pypi"


def release_base(version: str) -> str:
    return "https://github.com/%s/releases/download/v%s" % (REPO, version)


def fetch_bytes(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except urllib.error.URLError as exc:
        raise RuntimeError("download failed: %s (%s)" % (url, exc)) from exc


def extract_archive(archive: Path, dest: Path, info: dict) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if info["os_name"] == "windows" or archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
        return
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(dest)


def find_file(root: Path, name: str) -> Path | None:
    for path in root.rglob(name):
        if path.is_file():
            return path
    return None


def copy_binary(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    if os.name != "nt":
        dest.chmod(0o755)


def download_release(
    version: str | None = None,
    install_dir: Path | None = None,
    env: dict | None = None,
    fetch=None,
) -> dict:
    runtime = env if env is not None else os.environ
    if runtime.get("BEACON_SKIP_DOWNLOAD") == "1":
        raise RuntimeError(
            "beacon-core was not found and downloads are disabled (BEACON_SKIP_DOWNLOAD=1)."
        )

    info = detect_platform()
    ver = (version or runtime.get("BEACON_VERSION") or __version__).lstrip("v")
    getter = fetch or fetch_bytes
    base = release_base(ver)
    sums_text = getter(base + "/SHA256SUMS.txt").decode("utf-8")

    asset = release_asset_name(ver, info)
    try:
        payload = getter(base + "/" + asset)
    except Exception:
        bare = bare_asset_name(ver, info)
        if not bare:
            raise
        asset = bare
        payload = getter(base + "/" + asset)

    expected = expected_checksum(sums_text, asset)
    if not expected:
        raise RuntimeError("SHA256SUMS.txt has no entry for %s. Nothing was installed." % asset)

    tmp = Path(tempfile.mkdtemp(prefix="beacon-firewall-"))
    try:
        archive = tmp / asset
        archive.write_bytes(payload)
        actual = verify_file_checksum(archive, expected)

        core_src: Path | None
        app_src: Path | None = None
        if asset.endswith(".tar.gz") or asset.endswith(".zip"):
            unpack = tmp / "unpack"
            extract_archive(archive, unpack, info)
            core_src = find_file(unpack, binary_name(info))
            app_src = find_file(unpack, "beacon-app" + info["exe"])
        else:
            core_src = archive

        if core_src is None or not core_src.is_file():
            raise RuntimeError("beacon-core was not found inside %s." % asset)

        target_dir = Path(install_dir) if install_dir else default_install_dir(runtime)
        core_dest = target_dir / binary_name(info)
        copy_binary(core_src, core_dest)
        copy_binary(core_src, home_dir() / ".beacon" / binary_name(info))
        if app_src and app_src.is_file():
            copy_binary(app_src, target_dir / ("beacon-app" + info["exe"]))

        return {
            "version": ver,
            "asset": asset,
            "checksum": actual,
            "binary": core_dest,
            "install_dir": target_dir,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def ensure_binary(env: dict | None = None, fetch=None) -> tuple[Path, dict | None]:
    found = locate_binary(env)
    if found:
        return found, None
    installed = download_release(env=env, fetch=fetch)
    return Path(installed["binary"]), installed
