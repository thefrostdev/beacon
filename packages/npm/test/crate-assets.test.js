"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { packageRoot } = require("../lib/version");

const REPO = path.resolve(packageRoot(), "..", "..");

const PAIRS = [
  ["ui/index.html", "engine/packaged/ui/index.html"],
  ["ui/assets/brian-watch.png", "engine/packaged/ui/assets/brian-watch.png"],
  ["ui/assets/brian-angry.png", "engine/packaged/ui/assets/brian-angry.png"],
  ["ui/assets/brian-happy.png", "engine/packaged/ui/assets/brian-happy.png"],
  ["ui/assets/inter.woff2", "engine/packaged/ui/assets/inter.woff2"],
  ["ui/assets/jbm.woff2", "engine/packaged/ui/assets/jbm.woff2"],
  ["installer/beacon.ico", "engine/packaged/installer/beacon.ico"],
];

describe("crate packaged desktop assets", () => {
  it("match the repository ui and installer files", () => {
    if (!fs.existsSync(path.join(REPO, "ui", "index.html"))) return;
    for (const [source, packaged] of PAIRS) {
      const left = fs.readFileSync(path.join(REPO, source));
      const right = fs.readFileSync(path.join(REPO, packaged));
      assert.equal(left.equals(right), true, packaged + " drifted from " + source);
    }
  });
});
