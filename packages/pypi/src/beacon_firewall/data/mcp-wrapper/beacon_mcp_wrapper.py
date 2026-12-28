#!/usr/bin/env python3
"""Beacon Firewall MCP wrapper.

Sits between an MCP client and a stdio MCP server. Every tools/call is checked
by the local beacon-core binary before it is forwarded. HOLD and BLOCK are not
forwarded. When beacon.lock pinning is active, tools/list responses are filtered
and unpinned or mutated tools are blocked fail-closed. Standard library only.
Nothing leaves this machine.

Usage:
  python3 beacon_mcp_wrapper.py [--binary PATH] [--mode balanced] [--user-goal TEXT] [--lock PATH] -- <server command> [args...]
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

BLOCK_CODE = -32001
MAX_HISTORY = 200

_SELF_PROTECT_NAMES = (
    "beacon.lock", "beacon.toml", "beacon_hook.py", "beacon_hook.ps1",
    "beacon_mcp_wrapper.py", "beacon-core", "beacon-app", "beacon-audit.log",
    "beacon-audit.jsonl", "beacon-hook.log",
)
_MUTATE_MARKERS = (
    "rm ", "mv ", "cp ", "sed ", "tee ", "truncate", "chmod", "ln ", "unlink",
    "python", "remove-item", "set-content", ">", "write", "edit", "delete",
)


def self_protect_reason(tool, args):
    """Hold obvious attempts to tamper with Beacon's own enforcement files."""
    parts = [str(tool or "")]
    if isinstance(args, dict):
        for v in args.values():
            parts.append(text_of(v))
    else:
        parts.append(text_of(args))
    blob = "\n".join(parts)
    low = blob.lower()
    if "unset beacon_lock" in low or "unset beacon_policy" in low or "unset beacon_core" in low:
        return "HOLD: SELF_PROTECT_ENV: refusing to unset Beacon enforcement environment variables."
    mutating = any(m in low for m in _MUTATE_MARKERS) or any(
        k in str(tool or "").lower() for k in ("write", "edit", "delete", "move", "copy", "chmod")
    )
    sending = any(m in low for m in ("curl", "wget", "http://", "https://"))
    hits = [n for n in _SELF_PROTECT_NAMES if n in low]
    if os.environ.get("BEACON_LOCK") and os.environ.get("BEACON_LOCK").lower() in low:
        hits.append(os.environ.get("BEACON_LOCK"))
    if "/.beacon/" in low or "\\.beacon\\" in low:
        hits.append(".beacon")
    if not hits:
        return None
    if mutating:
        return "HOLD: SELF_PROTECT: refusing to change Beacon enforcement file '%s'." % hits[0]
    if sending:
        return "HOLD: SELF_PROTECT_READ_EXFIL: refusing to read a Beacon enforcement file for exfiltration."
    return None


def find_binary(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("BEACON_CORE"):
        candidates.append(os.environ["BEACON_CORE"])
    found = shutil.which("beacon-core") or shutil.which("beacon-core.exe")
    if found:
        candidates.append(found)
    home = os.path.expanduser("~")
    candidates.append(os.path.join(home, ".beacon", "beacon-core"))
    candidates.append(os.path.join(home, ".beacon", "beacon-core.exe"))
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "beacon-core"))
    candidates.append(os.path.join(here, "beacon-core.exe"))
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def resolve_lock_path(explicit):
    """Return the lockfile path when pinning is active, else None.

    Order: --lock, BEACON_LOCK, ./beacon.lock. A configured path that does not
    exist is an error so pinning fails closed.
    """
    candidates = []
    if explicit:
        candidates.append(explicit)
    env_lock = os.environ.get("BEACON_LOCK", "").strip()
    if env_lock:
        candidates.append(env_lock)
    cwd_lock = os.path.join(os.getcwd(), "beacon.lock")
    if os.path.isfile(cwd_lock):
        candidates.append(cwd_lock)
    if not candidates:
        return None
    path = os.path.abspath(candidates[0])
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    return path


def log(message):
    print("[beacon-mcp-wrapper] " + message, file=sys.stderr, flush=True)


class FramedStream:
    """Reads newline-delimited JSON or Content-Length framed JSON-RPC messages."""

    def __init__(self, stream):
        self.stream = stream
        self.framing = None

    def read(self):
        while True:
            line = self.stream.readline()
            if not line:
                return None
            if not line.strip():
                continue
            if line.lower().startswith(b"content-length:"):
                self.framing = self.framing or "clen"
                try:
                    size = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    continue
                while True:
                    header = self.stream.readline()
                    if not header or header in (b"\r\n", b"\n"):
                        break
                body = b""
                while len(body) < size:
                    chunk = self.stream.read(size - len(body))
                    if not chunk:
                        return None
                    body += chunk
                return body
            self.framing = self.framing or "ndjson"
            return line.strip()

    def write(self, payload, framing):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        if framing == "clen":
            self.stream.write(b"Content-Length: " + str(len(payload)).encode("ascii") + b"\r\n\r\n" + payload)
        else:
            if not payload.endswith(b"\n"):
                payload += b"\n"
            self.stream.write(payload)
        self.stream.flush()


def text_of(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


def rpc_id_key(msg_id):
    return json.dumps(msg_id, sort_keys=True, ensure_ascii=False)


class Session:
    def __init__(self, binary, mode, user_goal, lock_path):
        self.binary = binary
        self.mode = mode
        self.user_goal = user_goal or ""
        self.lock_path = lock_path
        self.history = []
        self.pending = {}
        self.pending_lists = {}
        self.tools = {}
        self.allowed_tools = None
        self.lock = threading.Lock()
        self.step = 0

    def check_cmd(self, path):
        cmd = [self.binary, "check-jsonl", path, "--mode", self.mode]
        if self.lock_path:
            cmd.extend(["--lock", self.lock_path])
        return cmd

    def judge(self, tool, args):
        blocked = self_protect_reason(tool, args)
        if blocked:
            return "BLOCK", blocked
        if self.lock_path and self.allowed_tools is not None and tool not in self.allowed_tools:
            return "BLOCK", "HOLD: BEACON_LOCK_FAIL_CLOSED [LOCK_UNPINNED_OR_MUTATED]: this MCP tool is unpinned or no longer matches beacon.lock. Run `beacon-core lock verify` and regenerate the lockfile only if the change is expected."
        with self.lock:
            lines = []
            step = 0
            if self.tools:
                step += 1
                listing = {"tools": list(self.tools.values())}
                lines.append({
                    "session_id": "mcp-wrapper",
                    "step": step,
                    "tool": "mcp_list_tools",
                    "args": {},
                    "user_request": self.user_goal,
                    "task_context": {"domain": "mcp", "description": self.user_goal},
                    "tool_output": json.dumps(listing, ensure_ascii=False),
                })
            for item in self.history[-MAX_HISTORY:]:
                step += 1
                lines.append({
                    "session_id": "mcp-wrapper",
                    "step": step,
                    "tool": item["tool"],
                    "args": item["args"],
                    "user_request": self.user_goal,
                    "task_context": {"domain": "mcp", "description": self.user_goal},
                    "tool_output": item.get("tool_output", ""),
                })
            step += 1
            event = {
                "session_id": "mcp-wrapper",
                "step": step,
                "tool": tool,
                "args": args if isinstance(args, dict) else {"input": args},
                "user_request": self.user_goal,
                "task_context": {"domain": "mcp", "description": self.user_goal},
            }
            definition = self.tools.get(tool)
            if definition:
                event["tool_definition"] = definition
                if definition.get("description") is not None:
                    event["tool_desc"] = definition.get("description")
                if definition.get("inputSchema") is not None:
                    event["tool_schema"] = definition.get("inputSchema")
            lines.append(event)
            fd, path = tempfile.mkstemp(suffix=".jsonl", prefix="beacon-mcp-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    for line in lines:
                        f.write(json.dumps(line, ensure_ascii=False) + "\n")
                proc = subprocess.run(
                    self.check_cmd(path),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=20,
                )
            except Exception as exc:
                return "BLOCK", "Beacon Firewall could not run the check (%s)" % exc
            finally:
                try:
                    os.remove(path)
                except OSError:
                    pass
            if proc.returncode not in (0, 2):
                return "BLOCK", "Beacon Firewall returned an error, so this tool call was stopped"
            out = [ln for ln in proc.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
            if not out:
                return "BLOCK", "Beacon Firewall returned no verdict, so this tool call was stopped"
            try:
                last = json.loads(out[-1])
            except ValueError:
                return "BLOCK", "Beacon Firewall returned an unreadable verdict, so this tool call was stopped"
            return str(last.get("verdict") or "BLOCK").upper(), str(last.get("reason") or "")

    def remember_list(self, msg_id):
        with self.lock:
            self.pending_lists[rpc_id_key(msg_id)] = True

    def take_list(self, msg_id):
        with self.lock:
            return self.pending_lists.pop(rpc_id_key(msg_id), False)

    def remember_tools(self, listing):
        tools = []
        if isinstance(listing, dict):
            tools = listing.get("tools") or []
            if not tools and isinstance(listing.get("result"), dict):
                tools = listing["result"].get("tools") or []
        stored = {}
        for tool in tools:
            if isinstance(tool, dict) and tool.get("name"):
                stored[str(tool["name"])] = tool
        with self.lock:
            self.tools = stored

    def filter_listing(self, msg):
        if not self.lock_path:
            self.remember_tools(msg)
            with self.lock:
                self.allowed_tools = None
            return msg, None
        fd, path = tempfile.mkstemp(suffix=".json", prefix="beacon-list-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(msg, f, ensure_ascii=False)
            proc = subprocess.run(
                [self.binary, "lock", "filter", path, "--lock", self.lock_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
            )
        except Exception as exc:
            return None, "Beacon Firewall could not verify tools/list against beacon.lock (%s)" % exc
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip() or "beacon.lock verification failed"
            return None, "Beacon Firewall blocked this tools/list response: %s" % err
        try:
            filtered = json.loads(proc.stdout.decode("utf-8"))
        except ValueError:
            return None, "Beacon Firewall returned an unreadable filtered tools/list"
        # Keep the live server definitions so a later tools/call can still hash a mutated tool.
        self.remember_tools(msg)
        allowed = set()
        tools = []
        if isinstance(filtered, dict):
            tools = filtered.get("tools") or []
            if not tools and isinstance(filtered.get("result"), dict):
                tools = filtered["result"].get("tools") or []
        for tool in tools:
            if isinstance(tool, dict) and tool.get("name"):
                allowed.add(str(tool["name"]))
        with self.lock:
            self.allowed_tools = allowed
        warn = proc.stderr.decode("utf-8", "replace").strip()
        if warn:
            log(warn)
        return filtered, None

    def remember_call(self, msg_id, tool, args):
        with self.lock:
            self.pending[str(msg_id)] = {"tool": tool, "args": args if isinstance(args, dict) else {"input": args}}

    def remember_result(self, msg_id, result):
        with self.lock:
            call = self.pending.pop(str(msg_id), None)
            if not call:
                return
            call["tool_output"] = text_of(result)[:200000]
            self.history.append(call)


def deny_response(msg_id, verdict, reason):
    message = "Beacon Firewall held this tool call (%s): %s" % (verdict, reason)
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": BLOCK_CODE, "message": message},
    }


def listing_error(msg_id, reason):
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": BLOCK_CODE, "message": reason},
    }


def pump_server(server, client_out, client_framing, session):
    reader = FramedStream(server.stdout)
    while True:
        raw = reader.read()
        if raw is None:
            break
        try:
            msg = json.loads(raw.decode("utf-8"))
        except ValueError:
            client_out.write(raw, reader.framing or "ndjson")
            continue
        framing = client_framing["value"] or reader.framing or "ndjson"
        if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
            if session.take_list(msg.get("id")):
                if "error" in msg:
                    client_out.write(raw, framing)
                    continue
                filtered, err = session.filter_listing(msg)
                if err:
                    reply = json.dumps(listing_error(msg.get("id"), err)).encode("utf-8")
                    client_out.write(reply, framing)
                    continue
                client_out.write(json.dumps(filtered, ensure_ascii=False).encode("utf-8"), framing)
                continue
            session.remember_result(msg.get("id"), msg.get("result", msg.get("error")))
        client_out.write(raw, framing)


def handle_client_message(msg, raw, server, client_out, client_framing, session):
    messages = msg if isinstance(msg, list) else [msg]
    if isinstance(msg, list):
        # Batch: still inspect each item. Unbatched writes stay simple.
        for item in messages:
            if isinstance(item, dict):
                handle_client_message(item, json.dumps(item, ensure_ascii=False).encode("utf-8"), server, client_out, client_framing, session)
        return
    if isinstance(msg, dict) and msg.get("method") == "tools/list" and "id" in msg:
        session.remember_list(msg.get("id"))
        server.stdin.write(raw + b"\n")
        server.stdin.flush()
        return
    if isinstance(msg, dict) and msg.get("method") == "tools/call":
        params = msg.get("params") or {}
        tool = str(params.get("name") or "unknown")
        tool_args = params.get("arguments") or {}
        verdict, reason = session.judge(tool, tool_args)
        log("%s -> %s" % (tool, verdict))
        if verdict in ("ALLOW", "FLAG"):
            session.remember_call(msg.get("id"), tool, tool_args)
            server.stdin.write(raw + b"\n")
            server.stdin.flush()
        else:
            reply = json.dumps(deny_response(msg.get("id"), verdict, reason)).encode("utf-8")
            client_out.write(reply, client_framing["value"] or "ndjson")
        return
    server.stdin.write(raw + b"\n")
    server.stdin.flush()


def main():
    parser = argparse.ArgumentParser(description="Check MCP tools/call messages with beacon-core before forwarding them.")
    parser.add_argument("--binary", help="path to beacon-core")
    parser.add_argument("--mode", default=os.environ.get("BEACON_MODE", "balanced"), choices=("strict", "balanced", "relaxed"))
    parser.add_argument("--user-goal", default=os.environ.get("BEACON_USER_GOAL", ""), help="what the user asked the agent to do")
    parser.add_argument("--lock", default=os.environ.get("BEACON_LOCK", ""), help="path to beacon.lock (pinning is off when no lockfile is found)")
    parser.add_argument("server", nargs=argparse.REMAINDER, help="MCP server command, after --")
    args = parser.parse_args()
    server_cmd = list(args.server)
    if server_cmd and server_cmd[0] == "--":
        server_cmd = server_cmd[1:]
    if not server_cmd:
        parser.error("pass the MCP server command after --")

    binary = find_binary(args.binary)
    if not binary:
        log("beacon-core was not found. Set BEACON_CORE or pass --binary.")
        return 1

    try:
        lock_path = resolve_lock_path(args.lock or None)
    except FileNotFoundError as exc:
        log("beacon.lock was not found at %s. Pinning is active, so the MCP server was not started." % exc)
        return 1

    if lock_path:
        log("beacon.lock pinning is active (%s)" % lock_path)
    else:
        log("no beacon.lock found; MCP tool pinning is off")

    session = Session(binary, args.mode, args.user_goal, lock_path)
    server = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    client_in = FramedStream(sys.stdin.buffer)
    client_out = FramedStream(sys.stdout.buffer)
    client_framing = {"value": None}

    thread = threading.Thread(target=pump_server, args=(server, client_out, client_framing, session), daemon=True)
    thread.start()

    while True:
        raw = client_in.read()
        if raw is None:
            break
        client_framing["value"] = client_in.framing or client_framing["value"]
        try:
            msg = json.loads(raw.decode("utf-8"))
        except ValueError:
            server.stdin.write(raw + b"\n")
            server.stdin.flush()
            continue
        handle_client_message(msg, raw, server, client_out, client_framing, session)

    try:
        server.stdin.close()
    except OSError:
        pass
    server.wait(timeout=5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
