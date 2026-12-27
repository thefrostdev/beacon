"""Offline download verification using a local archive fixture."""

from __future__ import annotations

import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from beacon_firewall.checksum import sha256_file
from beacon_firewall.download import download_release
from beacon_firewall.platform_info import detect_platform, release_asset_name


def make_fixture(tmp: Path):
    info = detect_platform()
    if info["os_name"] == "windows":
        return None
    stage_name = "beacon-v0.19.2-" + info["plat"]
    stage = tmp / stage_name
    stage.mkdir()
    core = stage / "beacon-core"
    core.write_text("#!/bin/sh\necho beacon-core 0.19.2\n", encoding="utf-8")
    core.chmod(0o755)
    asset = release_asset_name("0.19.2", info)
    archive = tmp / asset
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(stage, arcname=stage_name)
    digest = sha256_file(archive)
    sums = "%s  %s\n" % (digest, asset)
    return {"archive": archive, "asset": asset, "sums": sums, "digest": digest}


class DownloadTests(unittest.TestCase):
    def test_verified_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            if fixture is None:
                self.skipTest("windows zip fixture is not built in this test")
            install_dir = root / "install"
            home = root / "home"
            home.mkdir()
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = str(home)
            try:
                def fetch(url: str) -> bytes:
                    if url.endswith("/SHA256SUMS.txt"):
                        return fixture["sums"].encode("utf-8")
                    if url.endswith("/" + fixture["asset"]):
                        return fixture["archive"].read_bytes()
                    raise RuntimeError("unexpected url " + url)

                result = download_release(
                    version="0.19.2",
                    install_dir=install_dir,
                    env={"HOME": str(home)},
                    fetch=fetch,
                )
                self.assertEqual(result["asset"], fixture["asset"])
                self.assertTrue(Path(result["binary"]).is_file())
                self.assertEqual(result["checksum"], fixture["digest"])
            finally:
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home

    def test_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            if fixture is None:
                self.skipTest("windows zip fixture is not built in this test")

            def fetch(url: str) -> bytes:
                if url.endswith("/SHA256SUMS.txt"):
                    return (("0" * 64) + "  " + fixture["asset"] + "\n").encode("utf-8")
                if url.endswith("/" + fixture["asset"]):
                    return fixture["archive"].read_bytes()
                raise RuntimeError("unexpected url " + url)

            with self.assertRaises(RuntimeError):
                download_release(
                    version="0.19.2",
                    install_dir=root / "install",
                    env={},
                    fetch=fetch,
                )


if __name__ == "__main__":
    unittest.main()
