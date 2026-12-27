#!/usr/bin/env python3
"""Beacon Firewall MCP wrapper.

Sits between an MCP client and a stdio MCP server. Every tools/call is checked
by the local beacon-core binary before it is forwarded. HOLD and BLOCK are not
forwarded. Standard library only. Nothing leaves this machine.

Usage:
  python3 beacon_mcp_wrapper.py [--binary PATH] [--mode balanced] [--user-goal TEXT] -- <server command> [args...]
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


class Session:
    def __init__(self, binary, mode, user_goal):
        self.binary = binary
        self.mode = mode
        self.user_goal = user_goal or ""
        self.history = []
        self.pending = {}
        self.lock = threading.Lock()
        self.step = 0

    def judge(self, tool, args):
        with self.lock:
            lines = []
            step = 0
            for item in self.history[-MAX_HISTORY:]:
                step += 1
                lines.append({
                    "session_id": "mcp-wrapper",
                    "step": step,
                    "tool": item["tool"],
                    "args": item["args"],
                    "user_request": self.user_goal,
                    "task_context": {"description": self.user_goal},
                    "tool_output": item.get("tool_output", ""),
                })
            step += 1
            lines.append({
                "session_id": "mcp-wrapper",
                "step": step,
                "tool": tool,
                "args": args if isinstance(args, dict) else {"input": args},
                "user_request": self.user_goal,
                "task_context": {"description": self.user_goal},
            })
            fd, path = tempfile.mkstemp(suffix=".jsonl", prefix="beacon-mcp-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    for line in lines:
                        f.write(json.dumps(line, ensure_ascii=False) + "\n")
                proc = subprocess.run(
                    [self.binary, "check-jsonl", path, "--mode", self.mode],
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
        if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
            session.remember_result(msg.get("id"), msg.get("result", msg.get("error")))
        framing = client_framing["value"] or reader.framing or "ndjson"
        client_out.write(raw, framing)


def main():
    parser = argparse.ArgumentParser(description="Check MCP tools/call messages with beacon-core before forwarding them.")
    parser.add_argument("--binary", help="path to beacon-core")
    parser.add_argument("--mode", default=os.environ.get("BEACON_MODE", "balanced"), choices=("strict", "balanced", "relaxed"))
    parser.add_argument("--user-goal", default=os.environ.get("BEACON_USER_GOAL", ""), help="what the user asked the agent to do")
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

    session = Session(binary, args.mode, args.user_goal)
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
            continue
        server.stdin.write(raw + b"\n")
        server.stdin.flush()

    try:
        server.stdin.close()
    except OSError:
        pass
    server.wait(timeout=5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
