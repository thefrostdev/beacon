"use strict";

const fs = require("fs");
const path = require("path");
const { shareDir } = require("./version");
const { detectPlatform, binaryName, homeDir } = require("./platform");

function copyFile(src, dest, mode) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
  if (mode != null && process.platform !== "win32") fs.chmodSync(dest, mode);
}

function writeIfMissing(src, dest) {
  if (fs.existsSync(dest)) {
    return { wrote: false, dest };
  }
  copyFile(src, dest, 0o644);
  return { wrote: true, dest };
}

function hookSource() {
  const info = detectPlatform();
  const name = info.osName === "windows" ? "beacon_hook.ps1" : "beacon_hook.py";
  return path.join(shareDir(), "hooks", name);
}

function configName(agent) {
  const info = detectPlatform();
  const windows = info.osName === "windows";
  if (agent === "claude-code") return windows ? "settings.windows.json" : "settings.json";
  return windows ? "hooks.windows.json" : "hooks.json";
}

function copyHook(destDir) {
  const src = hookSource();
  const dest = path.join(destDir, path.basename(src));
  copyFile(src, dest, 0o755);
  return dest;
}

function copyBinaryIfPresent(binary, destDir) {
  if (!binary) return null;
  const dest = path.join(destDir, binaryName());
  copyFile(binary, dest, 0o755);
  return dest;
}

function setupClaudeCode(projectDir, binary) {
  if (!projectDir) throw new Error("Usage: beacon-firewall setup claude-code /path/to/project");
  const project = path.resolve(projectDir);
  const hooks = path.join(project, ".claude", "hooks");
  fs.mkdirSync(hooks, { recursive: true });
  const hook = copyHook(hooks);
  const copiedBinary = copyBinaryIfPresent(binary, hooks);
  const configSrc = path.join(shareDir(), "claude-code", configName("claude-code"));
  const configDest = path.join(project, ".claude", "settings.json");
  const config = writeIfMissing(configSrc, configDest);
  return { agent: "claude-code", project, hook, binary: copiedBinary, config };
}

function setupCursor(projectDir, binary) {
  if (!projectDir) throw new Error("Usage: beacon-firewall setup cursor /path/to/project");
  const project = path.resolve(projectDir);
  const hooks = path.join(project, ".cursor", "hooks");
  fs.mkdirSync(hooks, { recursive: true });
  const hook = copyHook(hooks);
  const copiedBinary = copyBinaryIfPresent(binary, hooks);
  const configSrc = path.join(shareDir(), "cursor", configName("cursor"));
  const configDest = path.join(project, ".cursor", "hooks.json");
  const config = writeIfMissing(configSrc, configDest);
  return { agent: "cursor", project, hook, binary: copiedBinary, config };
}

function setupCodex(binary, env) {
  const runtimeEnv = env || process.env;
  const dest = runtimeEnv.CODEX_HOME || path.join(homeDir(), ".codex");
  const hooks = path.join(dest, "hooks");
  fs.mkdirSync(hooks, { recursive: true });
  const hook = copyHook(hooks);
  const copiedBinary = copyBinaryIfPresent(binary, hooks);
  const configSrc = path.join(shareDir(), "codex", configName("codex"));
  const configDest = path.join(dest, "hooks.json");
  const config = writeIfMissing(configSrc, configDest);
  return { agent: "codex", dest, hook, binary: copiedBinary, config };
}

function mcpWrapperPath() {
  return path.join(shareDir(), "mcp-wrapper", "beacon_mcp_wrapper.py");
}

function hookPath() {
  return hookSource();
}

module.exports = {
  setupClaudeCode,
  setupCursor,
  setupCodex,
  mcpWrapperPath,
  hookPath,
};
