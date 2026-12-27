"use strict";

const crypto = require("crypto");
const fs = require("fs");

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function parseSha256Sums(text) {
  const map = Object.create(null);
  const lines = String(text || "").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const match = trimmed.match(/^([A-Fa-f0-9]{64})\s+\*?(.+)$/);
    if (!match) continue;
    map[match[2].trim()] = match[1].toLowerCase();
  }
  return map;
}

function expectedChecksum(sumsText, assetName) {
  const map = parseSha256Sums(sumsText);
  return map[assetName] || null;
}

function verifyFileChecksum(filePath, expectedHex) {
  const actual = sha256File(filePath);
  const expected = String(expectedHex || "").toLowerCase();
  if (!expected) {
    throw new Error("missing expected SHA-256 checksum");
  }
  if (actual !== expected) {
    throw new Error(
      "checksum mismatch for " + filePath + ". Expected " + expected + ", got " + actual + "."
    );
  }
  return actual;
}

module.exports = {
  sha256File,
  parseSha256Sums,
  expectedChecksum,
  verifyFileChecksum,
};
