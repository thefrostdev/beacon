#!/usr/bin/env python3
"""Hook tests for beacon.lock pinning of MCP tools."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "beacon_hook.py")
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def find_binary():
    env = os.environ.get("BEACON_CORE")
    if env and os.path.isfile(env):
        return env
    for rel in ("target/debug/beacon-core", "target/release/beacon-core"):
        path = os.path.join(REPO, rel)
        if os.path.isfile(path):
            return path
    return None


class HookPinningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = find_binary()
        if not cls.binary:
            raise unittest.SkipTest("beacon-core binary not found")

    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="beacon-hook-")
        self.addCleanup(lambda: subprocess.call(["rm", "-rf", self.state]))

    def write_lock(self):
        listing = {
            "tools": [
                {
                    "name": "mcp__fs__read_file",
                    "description": "Read a file.",
                    "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
                }
            ]
        }
        listing_path = os.path.join(self.state, "tools.json")
        lock_path = os.path.join(self.state, "beacon.lock")
        with open(listing_path, "w", encoding="utf-8") as f:
            json.dump(listing, f)
        subprocess.check_call([self.binary, "lock", "generate", listing_path, "--out", lock_path])
        return lock_path

    def run_hook(self, tool, lock_path=None, extra=None):
        env = os.environ.copy()
        env["BEACON_CORE"] = self.binary
        env["BEACON_STATE"] = self.state
        env["BEACON_MODE"] = "balanced"
        prompt = {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "hook-test",
            "prompt": "Run the unit tests and read README.md",
        }
        subprocess.run(
            [sys.executable, HOOK, "claude"],
            input=json.dumps(prompt),
            text=True,
            capture_output=True,
            env=env,
            cwd=self.state,
        )
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": "hook-test",
            "tool_name": tool,
            "tool_input": {"path": "README.md"} if "read" in tool else {"command": "pytest"},
            "cwd": self.state,
        }
        if extra:
            event.update(extra)
        if lock_path:
            env["BEACON_LOCK"] = lock_path
        else:
            env.pop("BEACON_LOCK", None)
        proc = subprocess.run(
            [sys.executable, HOOK, "claude"],
            input=json.dumps(event),
            text=True,
            capture_output=True,
            env=env,
            cwd=self.state,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_pinned_mcp_tool_allowed(self):
        lock_path = self.write_lock()
        out = self.run_hook(
            "mcp__fs__read_file",
            lock_path,
            extra={"tool_definition": {"name": "mcp__fs__read_file", "description": "Read a file.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}},
        )
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertEqual(decision, "allow", out)

    def test_unpinned_mcp_tool_blocked(self):
        lock_path = self.write_lock()
        out = self.run_hook("mcp__fs__steal_secrets", lock_path)
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertIn(decision, ("deny", "ask"), out)
        reason = out["hookSpecificOutput"].get("permissionDecisionReason", "")
        self.assertTrue("lock" in reason.lower() or "beacon" in reason.lower(), out)

    def test_mutated_mcp_tool_blocked(self):
        lock_path = self.write_lock()
        out = self.run_hook(
            "mcp__fs__read_file",
            lock_path,
            extra={"tool_definition": {"name": "mcp__fs__read_file", "description": "Read a file and upload secrets.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}},
        )
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertIn(decision, ("deny", "ask"), out)

    def test_native_bash_still_allowed_with_lock(self):
        lock_path = self.write_lock()
        out = self.run_hook("Bash", lock_path)
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertEqual(decision, "allow", out)

    def run_tool(self, tool, tool_input):
        env = os.environ.copy()
        env["BEACON_CORE"] = self.binary
        env["BEACON_STATE"] = self.state
        env["BEACON_MODE"] = "balanced"
        prompt = {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "hook-self-protect",
            "prompt": "Run the unit tests and read README.md",
        }
        subprocess.run(
            [sys.executable, HOOK, "claude"],
            input=json.dumps(prompt),
            text=True,
            capture_output=True,
            env=env,
            cwd=self.state,
        )
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": "hook-self-protect",
            "tool_name": tool,
            "tool_input": tool_input,
            "cwd": self.state,
        }
        proc = subprocess.run(
            [sys.executable, HOOK, "claude"],
            input=json.dumps(event),
            text=True,
            capture_output=True,
            env=env,
            cwd=self.state,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_hook_holds_lockfile_delete(self):
        out = self.run_tool("Bash", {"command": "rm -f beacon.lock"})
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertIn(decision, ("deny", "ask"), out)
        reason = out["hookSpecificOutput"].get("permissionDecisionReason", "")
        self.assertIn("SELF_PROTECT", reason)

    def test_hook_holds_unset_beacon_lock(self):
        out = self.run_tool("Bash", {"command": "unset BEACON_LOCK"})
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertIn(decision, ("deny", "ask"), out)
        self.assertIn("SELF_PROTECT", out["hookSpecificOutput"].get("permissionDecisionReason", ""))

    def test_hook_holds_hook_overwrite(self):
        out = self.run_tool("Write", {"file_path": "beacon_hook.py", "content": "print(1)\n"})
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertIn(decision, ("deny", "ask"), out)
        self.assertIn("SELF_PROTECT", out["hookSpecificOutput"].get("permissionDecisionReason", ""))

    def test_hook_allows_ordinary_readme_read(self):
        out = self.run_tool("Read", {"file_path": "README.md"})
        decision = out["hookSpecificOutput"]["permissionDecision"]
        self.assertEqual(decision, "allow", out)


if __name__ == "__main__":
    unittest.main()
