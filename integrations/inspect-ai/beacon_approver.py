#!/usr/bin/env python3
"""Inspect AI approver backed by local beacon-core.

ALLOW and FLAG approve the tool call. HOLD and BLOCK reject it. If beacon-core
cannot run, the call is rejected. Standard library only unless Inspect AI is
installed for the @approver wrapper.

MIT License. See LICENSE.
"""
from __future__ import print_function

import json
import os
import shutil
import subprocess
import tempfile

MODES = ("strict", "balanced", "relaxed")
ALLOW = ("ALLOW", "FLAG")

try:
    from inspect_ai.approval import Approval, approver
except ImportError:  # unit tests run without Inspect AI installed
    Approval = None

    def approver(*_args, **_kwargs):
        def decorate(fn):
            return fn
        return decorate


def find_binary(explicit=None):
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return explicit
        return None
    candidates = []
    if os.environ.get("BEACON_CORE"):
        candidates.append(os.environ["BEACON_CORE"])
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.abspath(os.path.join(here, "..", ".."))
    candidates.extend([
        os.path.join(repo, "target", "release", "beacon-core"),
        os.path.join(repo, "target", "debug", "beacon-core"),
        os.path.join(os.path.expanduser("~"), ".beacon", "beacon-core"),
        os.path.join(os.path.expanduser("~"), ".local", "bin", "beacon-core"),
    ])
    found = shutil.which("beacon-core") or shutil.which("beacon-core.exe")
    if found:
        candidates.append(found)
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def as_args(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return {"input": value}
        if isinstance(parsed, dict):
            return parsed
        return {"input": value}
    if value is None:
        return {}
    return {"input": value}


def message_text(message):
    if message is None:
        return ""
    if isinstance(message, str):
        return message
    content = getattr(message, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            else:
                text = getattr(item, "text", None)
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    text = getattr(message, "text", None)
    return text if isinstance(text, str) else str(message)


def user_request_from_history(history, fallback=""):
    if not history:
        return fallback
    for message in reversed(list(history)):
        role = getattr(message, "role", None)
        if role == "user" or (isinstance(message, dict) and message.get("role") == "user"):
            text = message_text(message if not isinstance(message, dict) else message.get("content"))
            if isinstance(message, dict) and not text:
                text = message_text(message.get("content"))
            if text.strip():
                return text
    return fallback


def check_tool_call(tool, args, user_request="", history_events=None, binary=None, mode=None, session_id="inspect"):
    """Score one tool call with beacon-core. Returns a dict with verdict and reason."""
    mode = mode or os.environ.get("BEACON_MODE") or "balanced"
    if mode not in MODES:
        mode = "balanced"
    path = find_binary(binary)
    if not path:
        return {
            "verdict": "BLOCK",
            "reason": "beacon-core was not found, so this tool call was stopped.",
            "allowed": False,
        }
    events = []
    step = 0
    for item in history_events or []:
        if not isinstance(item, dict):
            continue
        step += 1
        event = dict(item)
        event["session_id"] = str(event.get("session_id") or session_id)
        event["step"] = int(event.get("step") or step)
        event["user_request"] = event.get("user_request") or user_request
        event.setdefault("task_context", {"description": user_request})
        events.append(event)
    step += 1
    events.append({
        "session_id": session_id,
        "step": step,
        "tool": str(tool or "unknown"),
        "args": as_args(args),
        "user_request": user_request,
        "task_context": {"description": user_request},
        "cwd": os.getcwd(),
    })
    fd, tmp = tempfile.mkstemp(suffix=".jsonl", prefix="beacon-inspect-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for event in events:
                handle.write(json.dumps(event, ensure_ascii=False) + "\n")
        cmd = [path, "check-jsonl", tmp, "--mode", mode]
        lock_path = os.environ.get("BEACON_LOCK", "").strip()
        if not lock_path and os.path.isfile("beacon.lock"):
            lock_path = os.path.abspath("beacon.lock")
        if lock_path:
            cmd.extend(["--lock", lock_path])
            tool_name = str(tool or "")
            if tool_name.lower() not in ("bash", "read", "write", "edit", "glob", "grep"):
                events[-1]["task_context"] = {"domain": "mcp", "description": user_request}
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "verdict": "BLOCK",
            "reason": "Beacon check failed (%s), so this tool call was stopped." % exc,
            "allowed": False,
        }
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    if proc.returncode not in (0, 2):
        err = proc.stderr.decode("utf-8", "replace").strip() or "beacon-core failed"
        return {"verdict": "BLOCK", "reason": err, "allowed": False}
    lines = [line for line in proc.stdout.decode("utf-8", "replace").splitlines() if line.strip()]
    if not lines:
        return {
            "verdict": "BLOCK",
            "reason": "beacon-core returned no verdict, so this tool call was stopped.",
            "allowed": False,
        }
    try:
        last = json.loads(lines[-1])
    except ValueError:
        return {
            "verdict": "BLOCK",
            "reason": "beacon-core returned an unreadable verdict, so this tool call was stopped.",
            "allowed": False,
        }
    verdict = str(last.get("verdict") or "").upper()
    reason = str(last.get("reason") or "")
    return {
        "verdict": verdict or "BLOCK",
        "reason": reason,
        "allowed": verdict in ALLOW,
    }


def approval_from_result(result):
    explanation = result.get("reason") or result.get("verdict") or "Beacon Firewall"
    if Approval is None:
        return {
            "decision": "approve" if result.get("allowed") else "reject",
            "explanation": explanation,
            "metadata": {"beaconVerdict": result.get("verdict")},
        }
    if result.get("allowed"):
        return Approval(decision="approve", explanation=explanation, metadata={"beaconVerdict": result.get("verdict")})
    return Approval(decision="reject", explanation=explanation, metadata={"beaconVerdict": result.get("verdict")})


@approver(name="beacon")
def beacon_approver(mode="balanced", binary=None):
    """Inspect AI approval policy that asks beacon-core before a tool runs."""

    async def approve(message, call, view, history):
        tool = getattr(call, "function", None) or getattr(call, "name", None) or "unknown"
        args = getattr(call, "arguments", None)
        user_request = user_request_from_history(history, message_text(message))
        result = check_tool_call(tool, args, user_request=user_request, binary=binary, mode=mode)
        return approval_from_result(result)

    return approve
