"""SHA-256 helpers for official GitHub Release assets."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

SUM_LINE = re.compile(r"^([A-Fa-f0-9]{64})\s+\*?(.+)$")


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256_sums(text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = SUM_LINE.match(line)
        if not match:
            continue
        mapping[match.group(2).strip()] = match.group(1).lower()
    return mapping


def expected_checksum(sums_text: str, asset_name: str) -> str | None:
    return parse_sha256_sums(sums_text).get(asset_name)


def verify_file_checksum(path: str | Path, expected_hex: str) -> str:
    expected = (expected_hex or "").lower()
    if not expected:
        raise RuntimeError("missing expected SHA-256 checksum")
    actual = sha256_file(path)
    if actual != expected:
        raise RuntimeError(
            "checksum mismatch for %s. Expected %s, got %s." % (path, expected, actual)
        )
    return actual
