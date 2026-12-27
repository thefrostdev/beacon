"use strict";

const fs = require("fs");
const path = require("path");
const { binaryName, detectPlatform, homeDir } = require("./platform");

function isExecutable(filePath) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    if (process.platform === "win32") return true;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch (_err) {
    return false;
  }
}

function pathCandidates(env) {
  const runtimeEnv = env || process.env;
  const info = detectPlatform();
  const name = binaryName(info);
  const home = homeDir();
  const out = [];

  if (runtimeEnv.BEACON_CORE) out.push(runtimeEnv.BEACON_CORE);

  const pathValue = runtimeEnv.PATH || runtimeEnv.Path || "";
  for (const dir of pathValue.split(path.delimiter)) {
    if (dir) out.push(path.join(dir, name));
  }

  if (runtimeEnv.BEACON_INSTALL_DIR) {
    out.push(path.join(runtimeEnv.BEACON_INSTALL_DIR, name));
  }

  out.push(path.join(home, ".beacon", "bin", name));
  out.push(path.join(home, ".beacon", name));
  out.push(path.join(home, ".local", "bin", name));

  if (info.osName === "windows") {
    const localApp = runtimeEnv.LOCALAPPDATA;
    if (localApp) out.push(path.join(localApp, "Beacon", name));
  }

  const cwd = process.cwd();
  out.push(path.join(cwd, "target", "release", name));
  out.push(path.join(cwd, name));

  return out;
}

function locateBinary(env) {
  const seen = new Set();
  for (const candidate of pathCandidates(env)) {
    const resolved = path.resolve(candidate);
    if (seen.has(resolved)) continue;
    seen.add(resolved);
    if (isExecutable(resolved)) return resolved;
  }
  return null;
}

function defaultInstallDir(env) {
  const runtimeEnv = env || process.env;
  if (runtimeEnv.BEACON_INSTALL_DIR) return runtimeEnv.BEACON_INSTALL_DIR;
  return path.join(homeDir(), ".beacon", "bin");
}

module.exports = {
  isExecutable,
  pathCandidates,
  locateBinary,
  defaultInstallDir,
};
