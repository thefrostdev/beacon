"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { helpText } = require("../lib/cli");
const { packageRoot, shareDir } = require("../lib/version");

const BIN = path.join(packageRoot(), "bin", "beacon-firewall.js");

function runCli(args, env) {
  return spawnSync(process.execPath, [BIN].concat(args), {
    encoding: "utf8",
    env: Object.assign({}, process.env, env || {}),
  });
}

function writeFakeCore(dir) {
  const file = path.join(dir, process.platform === "win32" ? "beacon-core.exe" : "beacon-core");
  fs.writeFileSync(
    file,
    "#!/bin/sh\nif [ \"$1\" = version ] || [ \"$1\" = --version ]; then echo 'beacon-core 0.19.2 (fake)'; exit 0; fi\nif [ \"$1\" = demo ]; then echo 'demo-ok'; exit 0; fi\necho \"ran:$*\"; exit 0\n"
  );
  fs.chmodSync(file, 0o755);
  return file;
}

describe("beacon-firewall CLI", () => {
  it("prints help with no arguments", () => {
    const result = runCli([]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /npx beacon-firewall/);
    assert.match(result.stdout, /setup claude-code/);
    assert.match(result.stdout, /setup cursor/);
    assert.match(result.stdout, /setup codex/);
    assert.equal(result.stdout.includes(helpText()), true);
  });

  it("prints help for the help command", () => {
    const result = runCli(["help"]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /SHA256SUMS/);
  });

  it("prints the wrapper version", () => {
    const result = runCli(["version"], { BEACON_CORE: "", PATH: "", BEACON_SKIP_DOWNLOAD: "1" });
    assert.equal(result.status, 0);
    assert.match(result.stdout, /beacon-firewall 0\.19\.2/);
  });

  it("rejects an unknown command", () => {
    const result = runCli(["not-a-command"]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /unknown command/);
  });

  it("locates BEACON_CORE and passes demo through", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-cli-"));
    const fake = writeFakeCore(tmp);
    const which = runCli(["which"], { BEACON_CORE: fake, BEACON_SKIP_DOWNLOAD: "1" });
    assert.equal(which.status, 0);
    assert.equal(which.stdout.trim(), path.resolve(fake));

    const demo = runCli(["demo"], { BEACON_CORE: fake, BEACON_SKIP_DOWNLOAD: "1" });
    assert.equal(demo.status, 0);
    assert.match(demo.stdout, /demo-ok/);
  });

  it("sets up Cursor hooks in a temp project", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-setup-"));
    const fake = writeFakeCore(tmp);
    const project = path.join(tmp, "project");
    fs.mkdirSync(project);
    const result = runCli(["setup", "cursor", project], {
      BEACON_CORE: fake,
      BEACON_SKIP_DOWNLOAD: "1",
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.existsSync(path.join(project, ".cursor", "hooks", "beacon_hook.py")), true);
    assert.equal(fs.existsSync(path.join(project, ".cursor", "hooks.json")), true);
    assert.equal(fs.existsSync(path.join(project, ".cursor", "hooks", "beacon-core")), true);
  });

  it("sets up Claude Code hooks in a temp project", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-claude-"));
    const fake = writeFakeCore(tmp);
    const project = path.join(tmp, "project");
    fs.mkdirSync(project);
    const result = runCli(["setup", "claude-code", project], {
      BEACON_CORE: fake,
      BEACON_SKIP_DOWNLOAD: "1",
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.existsSync(path.join(project, ".claude", "settings.json")), true);
    assert.equal(fs.existsSync(path.join(project, ".claude", "hooks", "beacon_hook.py")), true);
  });

  it("sets up Codex hooks in a temp home", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-codex-"));
    const fake = writeFakeCore(tmp);
    const result = runCli(["setup", "codex"], {
      BEACON_CORE: fake,
      BEACON_SKIP_DOWNLOAD: "1",
      CODEX_HOME: tmp,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.existsSync(path.join(tmp, "hooks.json")), true);
    assert.equal(fs.existsSync(path.join(tmp, "hooks", "beacon_hook.py")), true);
  });

  it("bundles the MIT hook and MCP wrapper", () => {
    assert.equal(fs.existsSync(path.join(shareDir(), "hooks", "beacon_hook.py")), true);
    assert.equal(fs.existsSync(path.join(shareDir(), "mcp-wrapper", "beacon_mcp_wrapper.py")), true);
  });
});
