"""Offline smoke tests for the beacon-firewall Python CLI."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from beacon_firewall.checksum import expected_checksum, parse_sha256_sums, verify_file_checksum
from beacon_firewall.cli import help_text, main
from beacon_firewall.platform_info import detect_platform, release_asset_name


def run_cli(args, env=None):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, "-m", "beacon_firewall.cli"] + args,
        cwd=str(ROOT),
        env={**merged, "PYTHONPATH": str(SRC)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def write_fake_core(directory: Path) -> Path:
    path = directory / ("beacon-core.exe" if os.name == "nt" else "beacon-core")
    path.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = version ] || [ \"$1\" = --version ]; then echo 'beacon-core 0.19.2 (fake)'; exit 0; fi\n"
        "if [ \"$1\" = demo ]; then echo 'demo-ok'; exit 0; fi\n"
        "echo ran:$*\n"
        "exit 0\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


class CliTests(unittest.TestCase):
    def test_help(self):
        result = run_cli(["help"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("setup cursor", result.stdout)
        self.assertIn("SHA256SUMS", result.stdout)
        self.assertEqual(help_text().splitlines()[0], "Beacon Firewall")

    def test_unknown_command(self):
        result = run_cli(["not-a-command"])
        self.assertEqual(result.returncode, 1)
        self.assertIn("unknown command", result.stderr)

    def test_which_and_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = write_fake_core(Path(tmp))
            env = {"BEACON_CORE": str(fake), "BEACON_SKIP_DOWNLOAD": "1"}
            which = run_cli(["which"], env)
            self.assertEqual(which.returncode, 0, which.stderr)
            self.assertEqual(Path(which.stdout.strip()).resolve(), fake.resolve())
            demo = run_cli(["demo"], env)
            self.assertEqual(demo.returncode, 0, demo.stderr)
            self.assertIn("demo-ok", demo.stdout)

    def test_setup_cursor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = write_fake_core(root)
            project = root / "project"
            project.mkdir()
            result = run_cli(
                ["setup", "cursor", str(project)],
                {"BEACON_CORE": str(fake), "BEACON_SKIP_DOWNLOAD": "1"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((project / ".cursor" / "hooks" / "beacon_hook.py").is_file())
            self.assertTrue((project / ".cursor" / "hooks.json").is_file())

    def test_main_help(self):
        self.assertEqual(main(["help"]), 0)


class ChecksumTests(unittest.TestCase):
    SAMPLE = (
        "f109ec59339116c7c6861a51cb181937d73c99fd219d4a3946a127fa27ede041  beacon-v0.19.2-linux-x86_64.tar.gz\n"
        "524366e749a37d0035c2951f527359200210ec0c44ac0544cd6525debcd36e19 *beacon-v0.19.2-windows-x86_64.zip\n"
    )

    def test_parse(self):
        mapping = parse_sha256_sums(self.SAMPLE)
        self.assertEqual(
            mapping["beacon-v0.19.2-linux-x86_64.tar.gz"],
            "f109ec59339116c7c6861a51cb181937d73c99fd219d4a3946a127fa27ede041",
        )
        self.assertEqual(
            expected_checksum(self.SAMPLE, "beacon-v0.19.2-windows-x86_64.zip"),
            "524366e749a37d0035c2951f527359200210ec0c44ac0544cd6525debcd36e19",
        )

    def test_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asset.bin"
            path.write_bytes(b"beacon-firewall")
            with self.assertRaises(RuntimeError):
                verify_file_checksum(path, "0" * 64)


class PlatformTests(unittest.TestCase):
    def test_linux_asset(self):
        info = detect_platform("Linux", "x86_64")
        self.assertEqual(release_asset_name("0.19.2", info), "beacon-v0.19.2-linux-x86_64.tar.gz")

    def test_macos_asset(self):
        info = detect_platform("Darwin", "arm64")
        self.assertEqual(release_asset_name("0.19.2", info), "beacon-v0.19.2-macos-aarch64.tar.gz")


class BundleTests(unittest.TestCase):
    def test_bundled_files_match_integrations(self):
        repo_integrations = ROOT.parents[1] / "integrations"
        if not repo_integrations.is_dir():
            self.skipTest("integrations folder is not next to this package")
        pairs = [
            ("hooks/beacon_hook.py", "hooks/beacon_hook.py"),
            ("hooks/beacon_hook.ps1", "hooks/beacon_hook.ps1"),
            ("mcp-wrapper/beacon_mcp_wrapper.py", "mcp-wrapper/beacon_mcp_wrapper.py"),
            ("cursor/hooks.json", "cursor/hooks.json"),
            ("claude-code/settings.json", "claude-code/settings.json"),
            ("codex/hooks.json", "codex/hooks.json"),
        ]
        data = SRC / "beacon_firewall" / "data"
        for bundled, source in pairs:
            left = (data / bundled).read_bytes()
            right = (repo_integrations / source).read_bytes()
            self.assertEqual(left, right, bundled)


if __name__ == "__main__":
    unittest.main()
