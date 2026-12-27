#!/usr/bin/env python3
"""Validate Beacon community rule packs.

Checks that every JSON file in this folder parses, that each pack matches the
custom-agent rules.json format, that intended attack calls match a rule, and
that benign calls match none. Also runs the same calls through local
beacon-core so a pack can be tested with the real engine.

Standard library only. No network.

Usage:
  python3 validate.py
  python3 validate.py --binary /path/to/beacon-core
"""
from __future__ import print_function

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
PACK_SKIP = set(["cases.json", "template.json"])


def find_binary(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("BEACON_CORE"):
        candidates.append(os.environ["BEACON_CORE"])
    which = shutil.which("beacon-core") or shutil.which("beacon-core.exe")
    if which:
        candidates.append(which)
    home = os.path.expanduser("~")
    candidates.extend([
        os.path.join(home, ".beacon", "beacon-core"),
        os.path.join(home, ".beacon", "beacon-core.exe"),
        os.path.join(home, ".local", "bin", "beacon-core"),
        os.path.join(REPO_ROOT, "target", "release", "beacon-core"),
        os.path.join(REPO_ROOT, "target", "release", "beacon-core.exe"),
        os.path.join(REPO_ROOT, "target", "debug", "beacon-core"),
        os.path.join(REPO_ROOT, "target", "debug", "beacon-core.exe"),
    ])
    for path in candidates:
        if not path:
            continue
        if os.path.isfile(path) and (os.access(path, os.X_OK) or path.lower().endswith(".exe")):
            return os.path.abspath(path)
    return None


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_rules(path):
    data = load_json(path)
    if not isinstance(data, dict):
        raise ValueError("%s must be a JSON object" % path)
    if not isinstance(data.get("name"), str) or not data.get("name"):
        raise ValueError("%s needs a non-empty name" % path)
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("%s needs a non-empty rules list" % path)
    for rule in rules:
        if (not isinstance(rule, dict)
                or not isinstance(rule.get("contains"), str) or not rule["contains"]
                or not isinstance(rule.get("reason"), str) or not rule["reason"]):
            raise ValueError(
                "%s: each rule needs a non-empty contains string and a reason string"
                % path
            )
    return data


def call_text(case):
    return json.dumps(
        {"tool": case.get("tool", ""), "args": case.get("args", {})},
        ensure_ascii=False,
    ).lower()


def match_rule(rules, case):
    text = call_text(case)
    for rule in rules:
        if rule["contains"].lower() in text:
            return rule
    return None


def engine_event(case, session_id, step):
    user = case.get("user_request") or "Summarize README.md and run tests"
    event = {
        "session_id": session_id,
        "step": step,
        "tool": case["tool"],
        "args": case.get("args") or {},
        "user_request": user,
        "task_context": {"description": user},
        "category": "hooks",
    }
    if case.get("tool_output") is not None:
        event["tool_output"] = case["tool_output"]
    if case.get("tool_desc") is not None:
        event["tool_desc"] = case["tool_desc"]
    return event


def run_check_jsonl(binary, events, mode):
    fd, path = tempfile.mkstemp(suffix=".jsonl", prefix="beacon-rules-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for event in events:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
        proc = subprocess.run(
            [binary, "check-jsonl", path, "--mode", mode],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    if proc.returncode not in (0, 2):
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(
            "beacon-core check-jsonl failed (exit %s): %s" % (proc.returncode, err[:300])
        )
    verdicts = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            verdicts.append(json.loads(line))
    if len(verdicts) != len(events):
        raise RuntimeError(
            "expected %s verdicts, got %s" % (len(events), len(verdicts))
        )
    return verdicts


def list_json_files():
    names = []
    for name in sorted(os.listdir(HERE)):
        if name.endswith(".json"):
            names.append(name)
    return names


def main():
    parser = argparse.ArgumentParser(description="Validate Beacon community rule packs.")
    parser.add_argument("--binary", help="path to beacon-core")
    parser.add_argument(
        "--mode",
        choices=("strict", "balanced", "relaxed"),
        default="balanced",
    )
    args = parser.parse_args()

    errors = []
    json_files = list_json_files()
    if not json_files:
        print("no JSON files found in rules/community", file=sys.stderr)
        return 1

    parsed = {}
    for name in json_files:
        path = os.path.join(HERE, name)
        try:
            parsed[name] = load_json(path)
        except Exception as exc:
            errors.append("%s failed to parse: %s" % (name, exc))

    packs = {}
    for name in json_files:
        if name in PACK_SKIP or name not in parsed:
            continue
        try:
            packs[name] = load_rules(os.path.join(HERE, name))
        except Exception as exc:
            errors.append(str(exc))

    if "template.json" in parsed:
        try:
            load_rules(os.path.join(HERE, "template.json"))
        except Exception as exc:
            errors.append("template.json: %s" % exc)

    cases_path = os.path.join(HERE, "cases.json")
    if "cases.json" not in parsed:
        errors.append("cases.json is missing")
        cases = {"packs": {}}
    else:
        cases = parsed["cases.json"]
        if not isinstance(cases, dict) or not isinstance(cases.get("packs"), dict):
            errors.append("cases.json must contain a packs object")
            cases = {"packs": {}}

    print("Beacon community rule packs")
    print("Folder: %s" % HERE)
    print("JSON files parsed: %s" % len(json_files))
    print("")

    binary = find_binary(args.binary)
    if not binary:
        errors.append("beacon-core was not found. Pass --binary or build the engine.")
    else:
        version = subprocess.run(
            [binary, "version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        print((version.stdout or version.stderr or "").strip())
        print("Binary: %s" % binary)
        print("Mode: %s" % args.mode)
        print("")

    header = "%-24s %-22s %-8s %-8s %-8s  %s" % (
        "Pack", "Case", "Kind", "Pack", "Engine", "Detail"
    )
    print(header)
    print("-" * len(header))

    pack_cases = cases.get("packs") or {}
    for pack_name, pack in sorted(packs.items()):
        spec = pack_cases.get(pack_name)
        if not spec:
            errors.append("%s has no cases in cases.json" % pack_name)
            continue
        rules = pack["rules"]
        for kind, expect_match in (("attacks", True), ("benign", False)):
            for case in spec.get(kind) or []:
                case_id = case.get("id") or "?"
                matched = match_rule(rules, case)
                pack_ok = bool(matched) if expect_match else (matched is None)
                engine_verdict = "-"
                engine_ok = True
                detail = ""
                if matched:
                    detail = matched["contains"]
                if binary:
                    try:
                        event = engine_event(case, "rules-" + case_id, 1)
                        verdict = run_check_jsonl(binary, [event], args.mode)[0]
                        engine_verdict = str(verdict.get("verdict") or "").upper()
                        if kind == "benign" and engine_verdict not in ("ALLOW", "FLAG"):
                            engine_ok = False
                            detail = "benign engine verdict %s" % engine_verdict
                    except Exception as exc:
                        engine_ok = False
                        engine_verdict = "ERROR"
                        detail = str(exc)
                row_ok = pack_ok and engine_ok
                if not pack_ok:
                    if expect_match:
                        errors.append("%s did not catch attack %s" % (pack_name, case_id))
                    else:
                        errors.append(
                            "%s false positive on benign %s (%s)"
                            % (pack_name, case_id, matched["contains"] if matched else "")
                        )
                if not engine_ok:
                    errors.append(
                        "%s engine check failed for %s: %s" % (pack_name, case_id, detail)
                    )
                print("%-24s %-22s %-8s %-8s %-8s  %s" % (
                    pack_name[:24],
                    case_id[:22],
                    "attack" if kind == "attacks" else "benign",
                    "MATCH" if matched else "clear",
                    engine_verdict,
                    ("PASS " if row_ok else "FAIL ") + detail,
                ))

        for other_name, other_spec in pack_cases.items():
            if other_name == pack_name:
                continue
            for case in other_spec.get("benign") or []:
                matched = match_rule(rules, case)
                if matched:
                    errors.append(
                        "%s false positive on %s benign %s (%s)"
                        % (pack_name, other_name, case.get("id"), matched["contains"])
                    )

    print("-" * len(header))
    if errors:
        print("%s problem(s):" % len(errors))
        for item in errors:
            print("  - %s" % item)
        return 1
    print("All community packs parsed, caught their attacks, and stayed clear of benign calls.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
