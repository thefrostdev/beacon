"use strict";

const fs = require("fs");
const path = require("path");

function packageRoot() {
  return path.resolve(__dirname, "..");
}

function packageVersion() {
  const raw = fs.readFileSync(path.join(packageRoot(), "package.json"), "utf8");
  return JSON.parse(raw).version;
}

function shareDir() {
  return path.join(packageRoot(), "share");
}

module.exports = {
  packageRoot,
  packageVersion,
  shareDir,
};
