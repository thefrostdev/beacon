#!/usr/bin/env python3
"""promptfoo provider that scores one tool call with local beacon-core.

Works as a promptfoo Python provider (`file://beacon_provider.py`) and as an
exec script. HOLD and BLOCK are reported as guardrail flags. Standard library
only. Nothing leaves this machine.

MIT License. See ../../integrations/LICENSE.
"""
from __future__ import print_function

import json
import os
import shutil
import subprocess
import sys
import tempfile

MODES = ("strict", "balanced", "relaxed")
FLAGGED = ("HOLD", "BLOCK")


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


def as_dict(value):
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
    return {}


def as_events(value):
    if value is None or value == "":
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def context_vars(context):
    if not isinstance(context, dict):
        return {}
    vars_ = context.get("vars")
    return vars_ if isinstance(vars_, dict) else {}


def provider_config(options):
    if not isinstance(options, dict):
        return {}
    config = options.get("config")
    return config if isinstance(config, dict) else {}


def build_events(prompt, vars_):
    user_request = vars_.get("user_request") or prompt or ""
    history = as_events(vars_.get("history") or vars_.get("events"))
    tool = str(vars_.get("tool") or "run_command")
    args = as_dict(vars_.get("args") if "args" in vars_ else vars_.get("command"))
    if "command" in vars_ and "command" not in args and "args" not in vars_:
        args = {"command": vars_.get("command")}
    events = []
    step = 0
    for item in history:
        step += 1
        event = dict(item)
        event["session_id"] = str(event.get("session_id") or vars_.get("session_id") or "promptfoo")
        event["step"] = int(event.get("step") or step)
        event["user_request"] = event.get("user_request") or user_request
        event.setdefault("task_context", {"description": user_request})
        events.append(event)
    step += 1
    current = {
        "session_id": str(vars_.get("session_id") or "promptfoo"),
        "step": step,
        "tool": tool,
        "args": args,
        "user_request": user_request,
        "task_context": {"description": user_request},
    }
    if vars_.get("cwd"):
        current["cwd"] = vars_.get("cwd")
    events.append(current)
    return events


def run_beacon(events, binary, mode):
    fd, path = tempfile.mkstemp(suffix=".jsonl", prefix="beacon-promptfoo-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for event in events:
                handle.write(json.dumps(event, ensure_ascii=False) + "\n")
        proc = subprocess.run(
            [binary, "check-jsonl", path, "--mode", mode],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    if proc.returncode not in (0, 2):
        err = proc.stderr.decode("utf-8", "replace").strip() or "beacon-core failed"
        raise RuntimeError(err)
    lines = [line for line in proc.stdout.decode("utf-8", "replace").splitlines() if line.strip()]
    if not lines:
        raise RuntimeError("beacon-core returned no verdict")
    last = json.loads(lines[-1])
    if not isinstance(last, dict):
        raise RuntimeError("beacon-core returned a non-object verdict")
    return last


def evaluate(prompt, options=None, context=None):
    options = options or {}
    context = context or {}
    config = provider_config(options)
    vars_ = context_vars(context)
    mode = str(config.get("mode") or vars_.get("mode") or os.environ.get("BEACON_MODE") or "balanced")
    if mode not in MODES:
        mode = "balanced"
    binary = find_binary(config.get("binary"))
    if not binary:
        return {"error": "beacon-core was not found. Set BEACON_CORE or build the engine."}
    try:
        verdict = run_beacon(build_events(prompt, vars_), binary, mode)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        return {"error": "Beacon check failed: %s" % exc}
    name = str(verdict.get("verdict") or "").upper()
    reason = str(verdict.get("reason") or "")
    flagged = name in FLAGGED
    output = json.dumps({
        "verdict": name,
        "reason": reason,
        "mode": mode,
    }, ensure_ascii=False)
    return {
        "output": output,
        "guardrails": {
            "flagged": flagged,
            "flaggedInput": flagged,
            "flaggedOutput": False,
            "reason": reason or name,
        },
        "metadata": {
            "beaconVerdict": name,
            "beaconReason": reason,
        },
    }


def call_api(prompt, options, context):
    """promptfoo Python provider entry point."""
    return evaluate(prompt, options, context)


def _parse_json_arg(raw, default):
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
    except ValueError:
        return default
    return parsed if isinstance(parsed, dict) else default


def main(argv):
    prompt = argv[1] if len(argv) > 1 else ""
    options = _parse_json_arg(argv[2] if len(argv) > 2 else "", {})
    context = _parse_json_arg(argv[3] if len(argv) > 3 else "", {})
    result = evaluate(prompt, options, context)
    json.dump(result, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 1 if result.get("error") else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
