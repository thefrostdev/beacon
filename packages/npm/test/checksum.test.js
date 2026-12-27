"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {
  parseSha256Sums,
  expectedChecksum,
  verifyFileChecksum,
  sha256File,
} = require("../lib/checksum");

const SAMPLE = [
  "f109ec59339116c7c6861a51cb181937d73c99fd219d4a3946a127fa27ede041  beacon-v0.19.2-linux-x86_64.tar.gz",
  "524366e749a37d0035c2951f527359200210ec0c44ac0544cd6525debcd36e19 *beacon-v0.19.2-windows-x86_64.zip",
  "",
].join("\n");

describe("checksum helpers", () => {
  it("parses SHA256SUMS.txt entries", () => {
    const map = parseSha256Sums(SAMPLE);
    assert.equal(
      map["beacon-v0.19.2-linux-x86_64.tar.gz"],
      "f109ec59339116c7c6861a51cb181937d73c99fd219d4a3946a127fa27ede041"
    );
    assert.equal(
      expectedChecksum(SAMPLE, "beacon-v0.19.2-windows-x86_64.zip"),
      "524366e749a37d0035c2951f527359200210ec0c44ac0544cd6525debcd36e19"
    );
    assert.equal(expectedChecksum(SAMPLE, "missing.tar.gz"), null);
  });

  it("accepts a matching file checksum", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-sum-"));
    const file = path.join(tmp, "asset.bin");
    fs.writeFileSync(file, "beacon-firewall");
    const digest = sha256File(file);
    assert.equal(verifyFileChecksum(file, digest), digest);
  });

  it("rejects a checksum mismatch", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-bad-"));
    const file = path.join(tmp, "asset.bin");
    fs.writeFileSync(file, "beacon-firewall");
    assert.throws(
      () => verifyFileChecksum(file, "0".repeat(64)),
      /checksum mismatch/
    );
  });
});
