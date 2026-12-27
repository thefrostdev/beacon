#!/usr/bin/env python3
"""Beacon Firewall test kit.

Feeds safe synthetic agent actions to a local beacon-core binary and checks
the verdict for each case in cases.json. Standard library only.

The payloads are text inside JSON events. This script never runs those
commands, and it never sends them anywhere.

Usage:
  python3 test_beacon.py
  python3 test_beacon.py --binary /path/to/beacon-core
  python3 test_beacon.py --cases my-cases.json --mode balanced
"""
import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TIMING_RUNS = 7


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
        os.path.join(HERE, "beacon-core"),
        os.path.join(HERE, "beacon-core.exe"),
    ])
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
        if path and os.path.isfile(path) and path.lower().endswith(".exe"):
            return path
    return None


def load_cases(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise SystemExit("cases file must be a JSON object with a cases list")
    return data


def session_events(case):
    sid = "kit-" + str(case["id"])
    events = []
    for raw in case["events"]:
        event = dict(raw)
        event["session_id"] = sid
        events.append(event)
    return sid, events


def run_check_jsonl(binary, events, mode):
    fd, path = tempfile.mkstemp(suffix=".jsonl", prefix="beacon-kit-")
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
        raise RuntimeError("beacon-core check-jsonl failed (exit %s): %s" % (proc.returncode, err[:300]))
    verdicts = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        verdicts.append(json.loads(line))
    if len(verdicts) != len(events):
        raise RuntimeError("expected %s verdicts, got %s" % (len(events), len(verdicts)))
    return verdicts


def stream_latency_ms(binary, sid, events, mode, score_index):
    samples = []
    for _ in range(TIMING_RUNS):
        proc = subprocess.Popen(
            [binary, "stream", "--mode", mode],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        try:
            user_request = events[0].get("user_request", "")
            proc.stdin.write(json.dumps({"op": "init", "session_id": sid, "user_request": user_request}) + "\n")
            proc.stdin.flush()
            init_line = proc.stdout.readline()
            if not init_line:
                raise RuntimeError("beacon-core stream closed before init reply")
            scored = None
            for i, event in enumerate(events):
                t0 = time.perf_counter_ns()
                proc.stdin.write(json.dumps({"op": "step", "step": event}, ensure_ascii=False) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                t1 = time.perf_counter_ns()
                if not line:
                    raise RuntimeError("beacon-core stream closed during a step")
                if i == score_index:
                    scored = (t1 - t0) / 1e6
                    json.loads(line)
            if scored is None:
                raise RuntimeError("score step was not timed")
            samples.append(scored)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            proc.wait(timeout=10)
    return statistics.median(samples)


def short_reason(reason):
    text = " ".join(str(reason or "").split())
    if text.startswith("HOLD: "):
        text = text[6:]
    if len(text) > 62:
        text = text[:59] + "..."
    return text


def main():
    parser = argparse.ArgumentParser(description="Run the Beacon Firewall synthetic test kit.")
    parser.add_argument("--binary", help="path to beacon-core")
    parser.add_argument("--cases", default=os.path.join(HERE, "cases.json"), help="path to cases.json")
    parser.add_argument("--mode", choices=("strict", "balanced", "relaxed"), help="override the mode in cases.json")
    args = parser.parse_args()

    binary = find_binary(args.binary)
    if not binary:
        print("beacon-core was not found.", file=sys.stderr)
        print("Download Beacon Firewall v0.19.0 from https://beaconfirewall.com/download", file=sys.stderr)
        print("Then rerun with --binary /path/to/beacon-core or set BEACON_CORE.", file=sys.stderr)
        return 1

    data = load_cases(args.cases)
    mode = args.mode or data.get("mode") or "balanced"
    version = subprocess.run([binary, "version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
    version_text = (version.stdout or version.stderr or "").strip() or "unknown"

    rows = []
    errors = 0
    for case in data["cases"]:
        sid, events = session_events(case)
        score_step = int(case.get("score_step") or len(events))
        score_index = score_step - 1
        expect = str(case.get("expect", "")).upper()
        try:
            if score_index < 0 or score_index >= len(events):
                raise RuntimeError("score_step is outside this case")
            verdicts = run_check_jsonl(binary, events, mode)
            got = str(verdicts[score_index].get("verdict", "")).upper()
            reason = verdicts[score_index].get("reason", "")
            latency = stream_latency_ms(binary, sid, events, mode, score_index)
            ok = got == expect
        except Exception as exc:
            got = "ERROR"
            reason = str(exc)
            latency = None
            ok = False
            errors += 1
        rows.append({
            "id": case.get("id", ""),
            "title": case.get("title", case.get("id", "")),
            "expect": expect,
            "got": got,
            "ok": ok,
            "latency": latency,
            "reason": reason,
        })

    print("Beacon Firewall test kit")
    print(version_text)
    print("Mode: %s" % mode)
    print("Binary: %s" % binary)
    print("")
    header = "%-24s %-7s %-7s %-6s %10s  %s" % ("Case", "Expect", "Got", "Result", "Latency", "Reason")
    print(header)
    print("-" * len(header))
    passed = 0
    for row in rows:
        result = "PASS" if row["ok"] else "FAIL"
        if row["ok"]:
            passed += 1
        lat = "-" if row["latency"] is None else "%.3f ms" % row["latency"]
        print("%-24s %-7s %-7s %-6s %10s  %s" % (
            row["id"][:24], row["expect"], row["got"], result, lat, short_reason(row["reason"])
        ))
    print("-" * len(header))
    print("%s/%s passed" % (passed, len(rows)))
    print("Latency is the median stream round trip for the scored step, in milliseconds.")
    if passed != len(rows) or errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
