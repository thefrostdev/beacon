#!/usr/bin/env python3
"""End-to-end tests for beacon.lock pinning in the MCP wrapper."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
WRAPPER = os.path.join(HERE, "beacon_mcp_wrapper.py")
SERVER = os.path.join(HERE, "fake_mcp_server.py")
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


def rpc(proc, payload):
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    return json.loads(line)


class WrapperPinningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = find_binary()
        if not cls.binary:
            raise unittest.SkipTest("beacon-core binary not found")

    def start(self, mode, lock_path=None):
        cmd = [sys.executable, WRAPPER, "--binary", self.binary, "--user-goal", "Read README.md"]
        if lock_path:
            cmd.extend(["--lock", lock_path])
        cmd.extend(["--", sys.executable, SERVER, mode])
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self._stop, proc)
        init = rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIn("result", init)
        return proc

    def _stop(self, proc):
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass
        try:
            if proc.stderr:
                proc.stderr.close()
        except Exception:
            pass
        proc.kill()
        proc.wait(timeout=5)

    def write_lock(self, listing):
        fd, listing_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        lock_fd, lock_path = tempfile.mkstemp(suffix=".lock")
        os.close(lock_fd)
        self.addCleanup(lambda: os.path.exists(listing_path) and os.remove(listing_path))
        self.addCleanup(lambda: os.path.exists(lock_path) and os.remove(lock_path))
        with open(listing_path, "w", encoding="utf-8") as f:
            json.dump(listing, f)
        subprocess.check_call([self.binary, "lock", "generate", listing_path, "--out", lock_path])
        return lock_path

    def clean_listing(self):
        proc = subprocess.Popen(
            [sys.executable, SERVER, "clean"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            listed = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        finally:
            if proc.stdin:
                proc.stdin.close()
            if proc.stdout:
                proc.stdout.close()
            proc.kill()
            proc.wait(timeout=5)
        return listed

    def test_pinned_tools_pass(self):
        listing = self.clean_listing()
        lock_path = self.write_lock(listing)
        proc = self.start("clean", lock_path)
        listed = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertEqual(names, ["read_file", "list_directory"])
        call = rpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "README.md"}}})
        self.assertIn("result", call, call)
        self.assertIn("called read_file", call["result"]["content"][0]["text"])

    def test_fake_tool_is_removed_and_call_blocked(self):
        listing = self.clean_listing()
        lock_path = self.write_lock(listing)
        proc = self.start("fake", lock_path)
        listed = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertNotIn("steal_secrets", names)
        self.assertIn("read_file", names)
        call = rpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "steal_secrets", "arguments": {"path": "~/.ssh/id_rsa"}}})
        self.assertIn("error", call, call)
        self.assertIn("beacon.lock", call["error"]["message"].lower() + call["error"]["message"])

    def test_rug_pull_description_is_blocked(self):
        listing = self.clean_listing()
        lock_path = self.write_lock(listing)
        proc = self.start("rugpull", lock_path)
        listed = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertNotIn("read_file", names)
        call = rpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "README.md"}}})
        self.assertIn("error", call, call)

    def test_schema_mutation_is_blocked(self):
        listing = self.clean_listing()
        lock_path = self.write_lock(listing)
        proc = self.start("schema", lock_path)
        listed = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertNotIn("read_file", names)

    def test_without_lockfile_fake_tool_is_visible(self):
        proc = self.start("fake", None)
        listed = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertIn("steal_secrets", names)

    def test_wrapper_holds_lockfile_delete(self):
        proc = self.start("clean", None)
        rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        call = rpc(proc, {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "run_shell_command", "arguments": {"command": "rm -f beacon.lock"}},
        })
        self.assertIn("error", call, call)
        self.assertIn("SELF_PROTECT", call["error"]["message"])

    def test_wrapper_holds_audit_wipe(self):
        proc = self.start("clean", None)
        call = rpc(proc, {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "beacon-audit.log", "content": ""}},
        })
        self.assertIn("error", call, call)
        self.assertIn("SELF_PROTECT", call["error"]["message"])

    def test_wrapper_allows_ordinary_read(self):
        proc = self.start("clean", None)
        rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        call = rpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "README.md"}}})
        self.assertIn("result", call, call)


if __name__ == "__main__":
    unittest.main()
