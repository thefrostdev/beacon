"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { sha256File } = require("../lib/checksum");
const { downloadRelease } = require("../lib/download");
const { detectPlatform, releaseAssetName } = require("../lib/platform");

function makeReleaseFixture() {
  const info = detectPlatform();
  if (info.osName === "windows") {
    return null;
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-rel-"));
  const stageName = "beacon-v0.19.2-" + info.plat;
  const stage = path.join(tmp, stageName);
  fs.mkdirSync(stage);
  const core = path.join(stage, "beacon-core");
  fs.writeFileSync(core, "#!/bin/sh\necho beacon-core 0.19.2\n");
  fs.chmodSync(core, 0o755);
  const archive = path.join(tmp, releaseAssetName("0.19.2", info));
  const tar = spawnSync("tar", ["-czf", archive, "-C", tmp, stageName], { encoding: "utf8" });
  assert.equal(tar.status, 0, tar.stderr);
  const digest = sha256File(archive);
  const sums = digest + "  " + path.basename(archive) + "\n";
  return { tmp, archive, sums, asset: path.basename(archive) };
}

describe("offline download verification", () => {
  it("installs a verified local archive through a mock fetch", async () => {
    const fixture = makeReleaseFixture();
    if (!fixture) return;

    const installDir = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-install-"));
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-home-"));
    const originalHome = process.env.HOME;
    process.env.HOME = home;

    try {
      const result = await downloadRelease({
        version: "0.19.2",
        installDir,
        env: { HOME: home },
        fetchBuffer: async (url) => {
          if (url.endsWith("/SHA256SUMS.txt")) return Buffer.from(fixture.sums);
          if (url.endsWith("/" + fixture.asset)) return fs.readFileSync(fixture.archive);
          throw new Error("unexpected url " + url);
        },
      });
      assert.equal(result.asset, fixture.asset);
      assert.equal(fs.existsSync(result.binary), true);
      assert.equal(result.checksum, sha256File(fixture.archive));
    } finally {
      process.env.HOME = originalHome;
    }
  });

  it("refuses a checksum mismatch", async () => {
    const fixture = makeReleaseFixture();
    if (!fixture) return;
    await assert.rejects(
      () =>
        downloadRelease({
          version: "0.19.2",
          installDir: fs.mkdtempSync(path.join(os.tmpdir(), "beacon-bad-install-")),
          fetchBuffer: async (url) => {
            if (url.endsWith("/SHA256SUMS.txt")) {
              return Buffer.from("0".repeat(64) + "  " + fixture.asset + "\n");
            }
            if (url.endsWith("/" + fixture.asset)) return fs.readFileSync(fixture.archive);
            throw new Error("unexpected url " + url);
          },
        }),
      /checksum mismatch/
    );
  });

  it("refuses a missing checksum entry", async () => {
    const fixture = makeReleaseFixture();
    if (!fixture) return;
    await assert.rejects(
      () =>
        downloadRelease({
          version: "0.19.2",
          installDir: fs.mkdtempSync(path.join(os.tmpdir(), "beacon-nosum-")),
          fetchBuffer: async (url) => {
            if (url.endsWith("/SHA256SUMS.txt")) return Buffer.from("abcd  other-file\n");
            if (url.endsWith("/" + fixture.asset)) return fs.readFileSync(fixture.archive);
            throw new Error("unexpected url " + url);
          },
        }),
      /no entry/
    );
  });
});
