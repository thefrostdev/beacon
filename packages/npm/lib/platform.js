"use strict";

const os = require("os");

function detectPlatform(proc) {
  const runtime = proc || process;
  const platform = runtime.platform;
  const arch = runtime.arch;
  let osName;
  if (platform === "linux") osName = "linux";
  else if (platform === "darwin") osName = "macos";
  else if (platform === "win32") osName = "windows";
  else {
    throw new Error(
      "unsupported system '" + platform + "'. Beacon Firewall ships Linux, macOS and Windows builds."
    );
  }

  let cpu;
  if (arch === "x64") cpu = "x86_64";
  else if (arch === "arm64") cpu = "aarch64";
  else {
    throw new Error(
      "unsupported CPU '" + arch + "'. Beacon Firewall ships x86_64 and ARM64 (aarch64) builds."
    );
  }

  if (osName === "windows" && cpu !== "x86_64") {
    throw new Error("Windows builds are published for x86_64.");
  }

  return {
    osName,
    cpu,
    plat: osName + "-" + cpu,
    exe: osName === "windows" ? ".exe" : "",
    archiveExt: osName === "windows" ? ".zip" : ".tar.gz",
  };
}

function releaseAssetName(version, platformInfo) {
  const info = platformInfo || detectPlatform();
  return "beacon-v" + version + "-" + info.plat + info.archiveExt;
}

function bareAssetName(version, platformInfo) {
  const info = platformInfo || detectPlatform();
  if (info.osName === "windows") return null;
  return "beacon-core-v" + version + "-" + info.plat;
}

function binaryName(platformInfo) {
  const info = platformInfo || detectPlatform();
  return "beacon-core" + info.exe;
}

function homeDir() {
  return os.homedir();
}

module.exports = {
  detectPlatform,
  releaseAssetName,
  bareAssetName,
  binaryName,
  homeDir,
};
