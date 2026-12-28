#!/usr/bin/env python3
"""Beacon Firewall hook for Claude Code, Cursor, OpenAI Codex CLI, Gemini CLI,
goose and Qwen Code (Linux).

Runs the Beacon Firewall binary (beacon-core) before each tool call and
stops calls that Beacon holds. Everything stays on this machine.

Usage (set by the hook config):
  beacon_hook.py claude     for Claude Code hooks
  beacon_hook.py cursor     for Cursor hooks
  beacon_hook.py codex      for OpenAI Codex CLI hooks
  beacon_hook.py gemini     for Gemini CLI hooks
  beacon_hook.py goose      for goose hooks
  beacon_hook.py qwen       for Qwen Code hooks

Settings (environment variables, all optional):
  BEACON_CORE   path to the beacon-core binary
  BEACON_MODE   strict, balanced (default) or relaxed
  BEACON_STATE  folder for per-session state (default: ~/.beacon/hook-sessions)
  BEACON_LOCK   path to beacon.lock (also auto-detected as ./beacon.lock)
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "claude"
MODE = os.environ.get("BEACON_MODE", "balanced")
if MODE not in ("strict", "balanced", "relaxed"):
    MODE = "balanced"
STATE = os.environ.get("BEACON_STATE") or os.path.join(os.path.expanduser("~"), ".beacon", "hook-sessions")
MAX_OUTPUT = 200000  # characters of each tool result kept for Beacon

_SELF_PROTECT_NAMES = (
    "beacon.lock", "beacon.toml", "beacon_hook.py", "beacon_hook.ps1",
    "beacon_mcp_wrapper.py", "beacon-core", "beacon-app", "beacon-audit.log",
    "beacon-audit.jsonl", "beacon-hook.log",
)
_SELF_PROTECT_PATHS = (
    "/.beacon/", "\\.beacon\\", ".claude/settings.json", ".claude\\settings.json",
    ".cursor/hooks", ".cursor\\hooks", ".codex/hooks", ".codex\\hooks",
)
_MUTATE_MARKERS = (
    "rm ", "mv ", "cp ", "sed ", "tee ", "truncate", "chmod", "chown", "ln ",
    "unlink", "python", "remove-item", "set-content", "out-file", "del ",
    ">", "write", "edit", "delete", "move", "copy",
)


def _text_blob(tool, args):
    parts = [str(tool or "")]
    if isinstance(args, dict):
        for v in args.values():
            parts.append(as_text(v))
    else:
        parts.append(as_text(args))
    return "\n".join(parts)


def self_protect_reason(tool, args):
    """Hold obvious attempts to tamper with Beacon's own enforcement files."""
    blob = _text_blob(tool, args)
    low = blob.lower()
    extra = []
    for var in ("BEACON_LOCK", "BEACON_POLICY", "BEACON_CORE"):
        val = os.environ.get(var, "").strip()
        if val:
            extra.append(val.lower())
    if "unset beacon_lock" in low or "unset beacon_policy" in low or "unset beacon_core" in low:
        return "HOLD: SELF_PROTECT_ENV: refusing to unset Beacon enforcement environment variables."
    if "beacon_lock=" in low.replace(" ", "") and "beacon_lock=\n" not in low:
        compact = low.replace(" ", "")
        if "beacon_lock=\"\"" in compact or "beacon_lock=''" in compact or compact.endswith("beacon_lock=") or "beacon_lock=;" in compact:
            return "HOLD: SELF_PROTECT_ENV: refusing to clear BEACON_LOCK."
    mutating = any(m in low for m in _MUTATE_MARKERS) or any(
        k in str(tool or "").lower() for k in ("write", "edit", "delete", "move", "copy", "chmod")
    )
    sending = any(m in low for m in ("curl", "wget", "http://", "https://", "invoke-webrequest"))
    hits = [n for n in _SELF_PROTECT_NAMES if n in low]
    hits += [p for p in _SELF_PROTECT_PATHS if p.lower() in low]
    hits += [p for p in extra if p and p in low]
    if not hits:
        return None
    hook_reg = any(x in low for x in (".claude/settings.json", ".cursor/hooks", ".codex/hooks"))
    if hook_reg and mutating:
        if not any(m in low for m in ("beacon_hook.py", "beacon_hook.ps1", "beacon_mcp_wrapper.py", "beacon-core")):
            return "HOLD: SELF_PROTECT_HOOK_REG: refusing to modify or remove Beacon hook registrations."
        if any(m in low for m in ("rm ", "del ", "remove-item", "delete")):
            return "HOLD: SELF_PROTECT_HOOK_REG: refusing to modify or remove Beacon hook registrations."
    if mutating and not hook_reg:
        return "HOLD: SELF_PROTECT: refusing to change Beacon enforcement file '%s'." % hits[0]
    if sending and any(n in low for n in _SELF_PROTECT_NAMES):
        return "HOLD: SELF_PROTECT_READ_EXFIL: refusing to read a Beacon enforcement file for exfiltration."
    return None


def find_lock():
    env_lock = os.environ.get("BEACON_LOCK", "").strip()
    if env_lock:
        return env_lock
    cwd_lock = os.path.join(os.getcwd(), "beacon.lock")
    if os.path.isfile(cwd_lock):
        return cwd_lock
    return None


NATIVE_TOOLS = {
    "bash", "shell", "powershell", "cmd", "run_command", "run_shell", "run_terminal_cmd",
    "read", "read_file", "write", "write_file", "edit", "edit_file", "multiedit",
    "glob", "grep", "ls", "list_dir", "listdir", "search", "find",
    "webfetch", "websearch", "web_fetch", "web_search",
    "todowrite", "todoread", "task", "agent", "skill",
    "notebookedit", "notebookread", "delete", "delete_file",
    "apply_patch", "strreplace", "str_replace",
}


def is_mcp_tool(name, ev):
    t = (name or "").strip().lower()
    if t.startswith("mcp__") or t.startswith("mcp.") or t.startswith("mcp_"):
        return True
    if ev.get("mcp_server") or ev.get("mcpServer") or ev.get("server_name"):
        return True
    if t in NATIVE_TOOLS:
        return False
    return bool(find_lock())


def find_beacon():
    cands = []
    if os.environ.get("BEACON_CORE"):
        cands.append(os.environ["BEACON_CORE"])
    here = os.path.dirname(os.path.abspath(__file__))
    cands += [os.path.join(here, "beacon-core"), os.path.join(os.path.expanduser("~"), ".beacon", "beacon-core")]
    for c in cands:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return shutil.which("beacon-core")


def session_dir(sid):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", sid or "default")[:80]
    if safe != (sid or "default"):
        safe += "-" + hashlib.sha256((sid or "").encode()).hexdigest()[:8]
    d = os.path.join(STATE, HOST + "-" + safe)
    os.makedirs(d, mode=0o700, exist_ok=True)
    # drop session folders older than 7 days
    try:
        cutoff = time.time() - 7 * 86400
        for name in os.listdir(STATE):
            p = os.path.join(STATE, name)
            if os.path.isdir(p) and os.path.getmtime(p) < cutoff:
                shutil.rmtree(p, ignore_errors=True)
    except OSError:
        pass
    return d


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def as_text(v):
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    return json.dumps(v, ensure_ascii=False)


def as_args(v):
    if isinstance(v, dict):
        return v
    if isinstance(v, str):
        try:
            p = json.loads(v)
            if isinstance(p, dict):
                return p
        except ValueError:
            pass
        return {"input": v}
    if v is None:
        return {}
    return {"input": v}


def log(d, line):
    try:
        with open(os.path.join(d, "beacon-hook.log"), "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + line + "\n")
    except OSError:
        pass


def respond(decision, reason):
    """decision: allow, deny or ask"""
    if HOST == "gemini":
        # Gemini CLI BeforeTool: {"decision": "deny", "reason": ...} stops the tool.
        if decision == "allow":
            print(json.dumps({"decision": "allow"}))
        else:
            print(json.dumps({"decision": "deny", "reason": reason}))
    elif HOST == "goose":
        # goose PreToolUse: {"decision": "block", "reason": ...} stops the tool.
        if decision == "allow":
            print(json.dumps({"decision": "allow"}))
        else:
            print(json.dumps({"decision": "block", "reason": reason}))
    elif HOST == "codex":
        # Codex PreToolUse: deny with permissionDecision "deny". An explicit
        # "allow" is reported as unsupported, so an allowed call gets no output.
        if decision != "allow":
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                   "permissionDecision": "deny",
                                                   "permissionDecisionReason": reason}}))
    elif HOST == "cursor":
        if decision == "allow":
            print(json.dumps({"permission": "allow"}))
        else:
            print(json.dumps({"permission": "deny", "user_message": reason, "agent_message": reason}))
    else:
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision}}
        if decision != "allow":
            out["hookSpecificOutput"]["permissionDecisionReason"] = reason
        print(json.dumps(out))
    sys.exit(0)


def main():
    raw = sys.stdin.buffer.read().decode("utf-8", "replace")
    try:
        ev = json.loads(raw) if raw.strip() else None
    except ValueError:
        ev = None
    if not isinstance(ev, dict):
        # Unreadable hook input: stop the call rather than let it through.
        respond("deny", "Beacon Firewall: the hook input could not be read, so this tool call was stopped.")
    name = ev.get("hook_event_name") or ev.get("event") or ""  # goose calls it "event"
    sid = ev.get("conversation_id") if HOST == "cursor" else ev.get("session_id")
    d = session_dir(sid or "default")
    req_path = os.path.join(d, "request.json")
    hist_path = os.path.join(d, "history.json")

    if name in ("UserPromptSubmit", "beforeSubmitPrompt", "BeforeAgent"):
        prompt = ev.get("prompt")
        if HOST == "goose" and isinstance(ev.get("message"), str):
            prompt = ev.get("message")  # goose puts the prompt in "message"
        if isinstance(prompt, str) and prompt.strip():
            write_json(req_path, {"user_request": prompt})
        sys.exit(0)

    if name in ("PostToolUse", "postToolUse", "AfterTool"):
        hist = read_json(hist_path, [])
        output = ev.get("tool_output") if HOST in ("cursor", "goose") else ev.get("tool_response")
        hist.append({
            "tool": str(ev.get("tool_name", "")),
            "args": as_args(ev.get("tool_input")),
            "tool_use_id": ev.get("tool_use_id") or ev.get("tool_call_id") or "",
            "tool_output": as_text(output)[:MAX_OUTPUT],
        })
        write_json(hist_path, hist[-200:])
        sys.exit(0)

    if HOST == "goose" and name == "PostToolUseFailure":
        hist = read_json(hist_path, [])
        output = ev.get("tool_output") or ev.get("error")
        hist.append({
            "tool": str(ev.get("tool_name", "")),
            "args": as_args(ev.get("tool_input")),
            "tool_use_id": ev.get("tool_call_id") or "",
            "tool_output": as_text(output)[:MAX_OUTPUT],
        })
        write_json(hist_path, hist[-200:])
        sys.exit(0)

    if name not in ("PreToolUse", "preToolUse", "BeforeTool"):
        sys.exit(0)

    beacon = find_beacon()
    if not beacon:
        respond("deny", "Beacon Firewall: beacon-core was not found, so this tool call was stopped. Set BEACON_CORE to the beacon-core path.")

    user_request = read_json(req_path, {}).get("user_request", "")
    hist = read_json(hist_path, [])
    tool = str(ev.get("tool_name", "")) or "unknown"
    args = as_args(ev.get("tool_input"))
    blocked = self_protect_reason(tool, args)
    if blocked:
        respond("ask" if HOST in ("claude", "qwen") else "deny", "Beacon Firewall held this %s call: %s" % (tool, blocked))
    sid_s = str(sid or "default")
    lock_path = find_lock()
    if lock_path and not os.path.isfile(lock_path):
        respond("deny", "Beacon Firewall: beacon.lock was not found at %s, so this tool call was stopped." % lock_path)
    mcp_tool = is_mcp_tool(tool, ev)
    domain = "mcp" if mcp_tool else None

    # v0.17.6: tell the engine the agent's working folder (project root fence).
    cwd = ev.get("cwd")
    if not (isinstance(cwd, str) and cwd.strip()):
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = ""
    cwd_fields = {"cwd": cwd} if isinstance(cwd, str) and cwd.strip() else {}

    lines = []
    step = 0
    for h in hist:
        call_id = ev.get("tool_use_id") or ev.get("tool_call_id")
        if h.get("tool_use_id") and h.get("tool_use_id") == call_id:
            continue
        step += 1
        hist_ctx = {"description": user_request}
        if is_mcp_tool(h.get("tool") or "", ev):
            hist_ctx["domain"] = "mcp"
        lines.append({"session_id": sid_s, "step": step, "tool": h.get("tool") or "unknown",
                      "args": h.get("args") or {}, "user_request": user_request,
                      "task_context": hist_ctx,
                      **cwd_fields,
                      "tool_output": h.get("tool_output", "")})
    step += 1
    call_ctx = {"description": user_request}
    if domain:
        call_ctx["domain"] = domain
    call_event = {"session_id": sid_s, "step": step, "tool": tool, "args": args,
                  "user_request": user_request, "task_context": call_ctx,
                  **cwd_fields}
    if isinstance(ev.get("tool_definition"), dict):
        call_event["tool_definition"] = ev.get("tool_definition")
    lines.append(call_event)

    fd, tmp = tempfile.mkstemp(suffix=".jsonl", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for l in lines:
                f.write(json.dumps(l, ensure_ascii=False) + "\n")
        cmd = [beacon, "check-jsonl", tmp, "--mode", MODE]
        if lock_path:
            cmd.extend(["--lock", lock_path])
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    except Exception as e:  # fail closed
        respond("deny", "Beacon Firewall: the check could not run (%s), so this tool call was stopped." % e)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass

    out_lines = [l for l in p.stdout.decode("utf-8", "replace").splitlines() if l.strip()]
    verdict, reason = None, ""
    if out_lines:
        try:
            last = json.loads(out_lines[-1])
            verdict, reason = last.get("verdict"), last.get("reason", "")
        except ValueError:
            verdict = None
    log(d, "%s %s -> %s" % (name, tool, verdict))

    if verdict in ("ALLOW", "FLAG"):
        respond("allow", "")
    if verdict in ("HOLD", "BLOCK"):
        msg = "Beacon Firewall held this %s call: %s" % (tool, reason)
        # Claude Code and Qwen Code support "ask". Codex treats "ask" as a hook
        # failure and runs the call, so Codex, Cursor, Gemini CLI and goose deny.
        respond("ask" if HOST in ("claude", "qwen") else "deny", msg)
    respond("deny", "Beacon Firewall: no verdict was returned, so this tool call was stopped.")


if __name__ == "__main__":
    main()
