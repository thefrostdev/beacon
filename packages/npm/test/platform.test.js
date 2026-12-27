"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
  detectPlatform,
  releaseAssetName,
  bareAssetName,
} = require("../lib/platform");

describe("platform mapping", () => {
  it("maps linux x64 to the official archive name", () => {
    const info = detectPlatform({ platform: "linux", arch: "x64" });
    assert.equal(info.plat, "linux-x86_64");
    assert.equal(releaseAssetName("0.19.2", info), "beacon-v0.19.2-linux-x86_64.tar.gz");
    assert.equal(bareAssetName("0.19.2", info), "beacon-core-v0.19.2-linux-x86_64");
  });

  it("maps darwin arm64 to the official archive name", () => {
    const info = detectPlatform({ platform: "darwin", arch: "arm64" });
    assert.equal(info.plat, "macos-aarch64");
    assert.equal(releaseAssetName("0.19.2", info), "beacon-v0.19.2-macos-aarch64.tar.gz");
  });

  it("maps windows x64 to the official zip name", () => {
    const info = detectPlatform({ platform: "win32", arch: "x64" });
    assert.equal(info.plat, "windows-x86_64");
    assert.equal(releaseAssetName("0.19.2", info), "beacon-v0.19.2-windows-x86_64.zip");
    assert.equal(bareAssetName("0.19.2", info), null);
  });

  it("rejects an unsupported CPU", () => {
    assert.throws(() => detectPlatform({ platform: "linux", arch: "ia32" }), /unsupported CPU/);
  });
});
