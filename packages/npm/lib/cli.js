"use strict";

const { spawnSync } = require("child_process");
const { ensureBinary, downloadRelease } = require("./download");
const { locateBinary } = require("./locate");
const { packageVersion } = require("./version");
const {
  setupClaudeCode,
  setupCursor,
  setupCodex,
  mcpWrapperPath,
  hookPath,
} = require("./setup");

const CORE_COMMANDS = new Set([
  "version",
  "demo",
  "eval-frozen",
  "check-jsonl",
  "verify-audit",
  "stream",
  "lock",
  "kill",
  "unkill",
  "kill-status",
  "kill-pin",
  "kill-service",
  "kill-watchdog",
  "kill-recover-net",
  "--help",
  "-h",
  "help",
  "--version",
  "-V",
]);

const HOOK_HOSTS = new Set(["claude", "cursor", "codex", "gemini", "goose", "qwen"]);

function helpText() {
  return [
    "Beacon Firewall",
    "",
    "Usage:",
    "  npx beacon-firewall                 Show this help",
    "  npx beacon-firewall help            Show this help",
    "  npx beacon-firewall version         Print wrapper and engine versions",
    "  npx beacon-firewall which           Print the beacon-core path",
    "  npx beacon-firewall install         Download the official GitHub Release and verify SHA-256",
    "  npx beacon-firewall setup claude-code /path/to/project",
    "  npx beacon-firewall setup cursor /path/to/project",
    "  npx beacon-firewall setup codex",
    "  npx beacon-firewall hook <claude|cursor|codex|gemini|goose|qwen>",
    "  npx beacon-firewall mcp [--binary PATH] [--mode balanced] [--user-goal TEXT] -- <server command>",
    "  npx beacon-firewall demo            Pass through to beacon-core",
    "  npx beacon-firewall check-jsonl actions.jsonl --mode balanced",
    "  npx beacon-firewall lock generate tools-list.json --out beacon.lock",
    "",
    "The wrapper finds a local beacon-core binary, or downloads the matching",
    "official GitHub Release asset and checks it against SHA256SUMS.txt.",
    "After install, every check stays on this machine.",
    "",
    "Environment:",
    "  BEACON_CORE           Path to an existing beacon-core binary",
    "  BEACON_VERSION        Release version to download (default: this package version)",
    "  BEACON_INSTALL_DIR    Folder for downloaded binaries (default: ~/.beacon/bin)",
    "  BEACON_SKIP_DOWNLOAD  Set to 1 to disable downloads",
    "  BEACON_MODE           strict, balanced (default) or relaxed",
    "",
    "Guides: https://github.com/thefrostdev/beacon/tree/main/integrations",
  ].join("\n");
}

function pythonCmd() {
  if (process.platform === "win32") return "python";
  return "python3";
}

function runInherit(command, args, extraEnv) {
  const result = spawnSync(command, args, {
    stdio: "inherit",
    env: extraEnv || process.env,
  });
  if (result.error) {
    throw new Error("could not run " + command + ": " + result.error.message);
  }
  return result.status == null ? 1 : result.status;
}

function printSetupResult(result) {
  process.stdout.write("Installed the Beacon hook for " + result.agent + "\n");
  if (result.hook) process.stdout.write("  hook: " + result.hook + "\n");
  if (result.binary) process.stdout.write("  binary: " + result.binary + "\n");
  if (result.config) {
    if (result.config.wrote) process.stdout.write("  wrote " + result.config.dest + "\n");
    else {
      process.stdout.write("  left existing " + result.config.dest + " unchanged\n");
      process.stdout.write("  merge the bundled hooks into that file yourself\n");
    }
  }
}

async function withBinary(env) {
  const ready = await ensureBinary({ env });
  if (ready.downloaded) {
    process.stderr.write(
      "Installed beacon-core " + ready.install.version + " to " + ready.install.binary + "\n"
    );
    process.stderr.write("SHA-256 verified: " + ready.install.checksum + "\n");
  }
  return ready.binary;
}

async function main(argv, env) {
  const args = argv || [];
  const runtimeEnv = env || process.env;
  const command = args[0];

  if (!command || command === "help" || command === "--help" || command === "-h") {
    process.stdout.write(helpText() + "\n");
    return 0;
  }

  if (command === "version" || command === "--version" || command === "-V") {
    process.stdout.write("beacon-firewall " + packageVersion() + "\n");
    const binary = locateBinary(runtimeEnv);
    if (!binary) {
      process.stdout.write("beacon-core: not found\n");
      return 0;
    }
    return runInherit(binary, ["version"], runtimeEnv);
  }

  if (command === "which") {
    const binary = locateBinary(runtimeEnv);
    if (!binary) {
      process.stderr.write("beacon-core was not found. Run: npx beacon-firewall install\n");
      return 1;
    }
    process.stdout.write(binary + "\n");
    return 0;
  }

  if (command === "install") {
    const installed = await downloadRelease({ env: runtimeEnv });
    process.stdout.write("Installed Beacon Firewall v" + installed.version + "\n");
    process.stdout.write("  asset: " + installed.asset + "\n");
    process.stdout.write("  SHA-256: " + installed.checksum + "\n");
    process.stdout.write("  binary: " + installed.binary + "\n");
    process.stdout.write("Next: npx beacon-firewall demo\n");
    return 0;
  }

  if (command === "setup") {
    const agent = args[1];
    const binary = await withBinary(runtimeEnv);
    if (agent === "claude-code" || agent === "claude") {
      printSetupResult(setupClaudeCode(args[2], binary));
      return 0;
    }
    if (agent === "cursor") {
      printSetupResult(setupCursor(args[2], binary));
      return 0;
    }
    if (agent === "codex") {
      printSetupResult(setupCodex(binary, runtimeEnv));
      return 0;
    }
    throw new Error("Usage: beacon-firewall setup <claude-code|cursor|codex> [project]");
  }

  if (command === "hook") {
    const host = args[1];
    if (!HOOK_HOSTS.has(host)) {
      throw new Error("Usage: beacon-firewall hook <claude|cursor|codex|gemini|goose|qwen>");
    }
    const binary = await withBinary(runtimeEnv);
    const nextEnv = Object.assign({}, runtimeEnv, { BEACON_CORE: binary });
    return runInherit(pythonCmd(), [hookPath(), host].concat(args.slice(2)), nextEnv);
  }

  if (command === "mcp") {
    const binary = await withBinary(runtimeEnv);
    const mcpArgs = [mcpWrapperPath(), "--binary", binary].concat(args.slice(1));
    return runInherit(pythonCmd(), mcpArgs, runtimeEnv);
  }

  if (command === "run") {
    const binary = await withBinary(runtimeEnv);
    return runInherit(binary, args.slice(1), runtimeEnv);
  }

  if (CORE_COMMANDS.has(command)) {
    const binary = await withBinary(runtimeEnv);
    const coreArgs = command === "help" || command === "-h" ? ["--help"] : args;
    return runInherit(binary, coreArgs, runtimeEnv);
  }

  throw new Error("unknown command '" + command + "'. Run: npx beacon-firewall help");
}

module.exports = {
  main,
  helpText,
  CORE_COMMANDS,
};
