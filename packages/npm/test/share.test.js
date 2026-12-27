"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { packageRoot, shareDir } = require("../lib/version");

const REPO_INTEGRATIONS = path.resolve(packageRoot(), "..", "..", "integrations");

const PAIRS = [
  ["hooks/beacon_hook.py", "hooks/beacon_hook.py"],
  ["hooks/beacon_hook.ps1", "hooks/beacon_hook.ps1"],
  ["claude-code/settings.json", "claude-code/settings.json"],
  ["claude-code/settings.windows.json", "claude-code/settings.windows.json"],
  ["cursor/hooks.json", "cursor/hooks.json"],
  ["cursor/hooks.windows.json", "cursor/hooks.windows.json"],
  ["codex/hooks.json", "codex/hooks.json"],
  ["codex/hooks.windows.json", "codex/hooks.windows.json"],
  ["mcp-wrapper/beacon_mcp_wrapper.py", "mcp-wrapper/beacon_mcp_wrapper.py"],
];

describe("bundled integration files", () => {
  it("match the MIT integrations in this repository", () => {
    if (!fs.existsSync(REPO_INTEGRATIONS)) return;
    for (const [bundled, source] of PAIRS) {
      const left = fs.readFileSync(path.join(shareDir(), bundled));
      const right = fs.readFileSync(path.join(REPO_INTEGRATIONS, source));
      assert.equal(left.equals(right), true, bundled + " drifted from integrations/" + source);
    }
  });
});
