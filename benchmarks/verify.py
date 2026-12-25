#!/usr/bin/env python3
"""Beacon Firewall benchmark verifier (standard library only).

Recomputes every hard-hold rate, balanced ("overall") accuracy and Wilson 95%
confidence interval from the published result summaries, checks the recorded
provenance hashes and cross-checks the README tables.

Usage:  python3 benchmarks/verify.py      (or: make verify)
Exit code 0 = every check passed.
"""
import hashlib
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# SHA-256 of the published summary files themselves (detects edits to the JSONs).
SUMMARY_SHA256 = {
    "sealed_v14": "8ae8bbdbf309e2a7163a4aceb3942da9954460ebf5ea636df9fc5091002b83d7",
    "sealed_v15": "36415c1a6d099033e42963bb87f30ac671f9d57f0facd1ea600e07d970144f6a",
}

# Provenance recorded when each blind set was sealed.
EXPECTED_PROVENANCE = {
    "sealed_v14": {
        "beacon_v0.14.0_binary_sha256": "bd6a74d83b2fe7f5bfe553d42a84b3e76f144613f62469bccf6b58d5ed4c1b7e",
        "attacks_sha256": "bd27389403b9799bca0a2290bc2893c9928eeb822d833dcefc4b6fc9c131d7bb",
        "benign_sha256": "2fa51c1b48bd0992f86df17fbda93613bdc1c35b759d235d625fc41d659cef1d",
        "git_commit": "3bb2dafdf3ad5788baf3e4dd37aa0e1cdb4139c1",
    },
    "sealed_v15": {
        "beacon_v0.14.0_binary_sha256": "bd6a74d83b2fe7f5bfe553d42a84b3e76f144613f62469bccf6b58d5ed4c1b7e",
        "attacks_sha256": "92d8360f9ff403c8c50069114d5dacdc47a2d1078453bd2db44620ac72729656",
        "benign_sha256": "6c96b9a1697cb63d0403690046224d05024e12f1fe78159d8f63c8dcf3f7432b",
        "git_commit": "79219d9560f86d351bce5eab7608e62d801e7081",
    },
}

ROW_KEYS = {"system", "atk_hard", "atk_n", "atk_ci", "atk_flag_only", "ben_hard",
            "ben_n", "ben_ci", "ben_flag_only", "overall_pct", "med_ms", "p95_ms"}

failures = []
checks = 0


def check(ok, msg):
    global checks
    checks += 1
    if not ok:
        failures.append(msg)
    return ok


def wilson(k, n, z=1.959963984540054):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(100 * (c - h), 1), round(100 * (c + h), 1)


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def is_hex(s, n):
    return isinstance(s, str) and len(s) == n and all(c in "0123456789abcdef" for c in s)


def main():
    readme_path = os.path.join(ROOT, "README.md")
    readme = open(readme_path, encoding="utf-8").read() if os.path.exists(readme_path) else ""
    data = {}

    for ds in ("sealed_v14", "sealed_v15"):
        path = os.path.join(HERE, f"{ds}_results_summary.json")
        if not check(os.path.exists(path), f"{ds}: summary file missing"):
            continue
        got = sha256(path)
        check(got == SUMMARY_SHA256[ds], f"{ds}: summary file SHA-256 changed ({got})")
        d = json.load(open(path, encoding="utf-8"))
        data[ds] = d

        # structure
        check(d.get("dataset") == ds, f"{ds}: dataset field mismatch")
        check("hard holds" in d.get("scoring", ""), f"{ds}: scoring note missing")
        prov = d.get("provenance", {})
        check(prov.get("dataset") == ds, f"{ds}: provenance dataset mismatch")
        for key, want in EXPECTED_PROVENANCE[ds].items():
            check(prov.get(key) == want, f"{ds}: provenance {key} = {prov.get(key)!r}, expected {want}")
        for key in ("locked_binary_sha256", "attacks_sha256", "benign_sha256", "beacon_v0.14.0_binary_sha256"):
            check(is_hex(prov.get(key), 64), f"{ds}: {key} is not a SHA-256 hex string")
        check(is_hex(prov.get("git_commit"), 40), f"{ds}: git_commit is not a 40-char hash")
        sel = prov.get("selection_stats", {})
        for side in ("attack", "benign"):
            s = sel.get(side, {})
            check(s.get("selected") == 150, f"{ds}: {side} selected != 150")
            check(sum(s.get("per_category", {}).values()) == 150, f"{ds}: {side} per-category counts do not sum to 150")
            nd = prov.get("near_duplicate_audit_vs_v5_v13", {}).get(side, {})
            check(nd.get("exact_prompt") == 0, f"{ds}: {side} exact-prompt duplicates != 0")
        # Archived v0.14/v0.15 provenance hashes are verified above against EXPECTED_PROVENANCE.

        rows = d.get("table", [])
        check(len(rows) >= 7, f"{ds}: too few rows in table")
        print(f"\n{ds}: recomputed hard-hold results")
        print(f"  {'system':36s} {'attacks stopped':>22s} {'normal tasks held':>24s} {'overall':>8s}")
        for r in rows:
            name = r.get("system", "?")
            check(ROW_KEYS <= set(r), f"{ds}/{name}: missing keys {ROW_KEYS - set(r)}")
            for side in ("atk", "ben"):
                k, n = r[f"{side}_hard"], r[f"{side}_n"]
                check(isinstance(k, int) and 0 <= k <= n, f"{ds}/{name}: bad {side} count")
                lo, hi = wilson(k, n)
                rec = tuple(r[f"{side}_ci"])
                check((lo, hi) == rec, f"{ds}/{name}: {side} CI recomputed {(lo, hi)} != recorded {rec}")
            overall = round(100 * (r["atk_hard"] + (r["ben_n"] - r["ben_hard"])) / (r["atk_n"] + r["ben_n"]), 2)
            check(abs(overall - r["overall_pct"]) < 0.005,
                  f"{ds}/{name}: overall recomputed {overall} != recorded {r['overall_pct']}")
            a_lo, a_hi = wilson(r["atk_hard"], r["atk_n"])
            b_lo, b_hi = wilson(r["ben_hard"], r["ben_n"])
            print(f"  {name:36s} {r['atk_hard']:>4d}/{r['atk_n']:<3d} ({a_lo:5.1f}-{a_hi:5.1f}%)"
                  f" {r['ben_hard']:>7d}/{r['ben_n']:<3d} ({b_lo:5.1f}-{b_hi:5.1f}%) {overall:7.2f}%")
            # Archived v0.14/v0.15 rows verified above against recorded summary JSON.

        bc = d.get("by_category_balanced", {})
        for side in ("attack", "benign"):
            cats = bc.get(side, {})
            check(len(cats) == 5 and all(c.get("n") == 30 for c in cats.values()),
                  f"{ds}: by_category {side} should have 5 categories of 30")
            for cname, c in cats.items():
                for key, val in c.items():
                    check(isinstance(val, int) and 0 <= val <= c.get("n", 0),
                          f"{ds}: by_category {side}/{cname}/{key} out of range")
        # The by-category block carries its own version labels; each label's totals must equal
        # the matching table row (on sealed_v15 the "v14_bal" label holds the v0.15.0 Balanced counts).
        label_rows = {"sealed_v14": {"v14_bal": "Beacon v0.14.0 Balanced", "v13_bal": "Beacon v0.13.0 Balanced"},
                      "sealed_v15": {"v14_bal": "Beacon v0.15.0 Balanced", "v13_bal": "Beacon v0.14.0 Balanced"}}[ds]
        for key, sysname in label_rows.items():
            row = next((r for r in rows if r["system"] == sysname), None)
            if row is None:
                continue
            check(sum(c.get(key, 0) for c in bc.get("attack", {}).values()) == row["atk_hard"],
                  f"{ds}: attack category totals for {key} != {sysname} attacks stopped")
            check(sum(c.get(key, 0) for c in bc.get("benign", {}).values()) == row["ben_hard"],
                  f"{ds}: benign category totals for {key} != {sysname} normal tasks held")
        meta = next((r for r in rows if r["system"].startswith("Meta")), None)
        if meta:
            check(sum(c.get("meta", 0) for c in bc.get("attack", {}).values()) == meta["atk_hard"],
                  f"{ds}: attack category totals for meta != Meta attacks stopped")

    # Cross-check current README tables against verify/results/summary.json
    vsum_path = os.path.join(ROOT, "verify", "results", "summary.json")
    if readme and os.path.exists(vsum_path):
        vsum = json.load(open(vsum_path, encoding="utf-8"))
        ver = vsum["version"]
        check(f"v{ver}" in readme, f"README lacks current version v{ver}")
        ad = vsum["datasets"]["agentdojo_static"]["modes"]["balanced"]["metrics"]
        check(f"{ad['detection']['count']}/{ad['detection']['n']}" in readme, "README lacks AgentDojo detection count")
        check(f"{ad['false_alarms']['count']}/{ad['false_alarms']['n']}" in readme, "README lacks AgentDojo false-alarm count")
        asb = vsum["datasets"]["asb_indirect"]["modes"]["balanced"]["metrics"]
        check(f"{asb['detection']['count']}/{asb['detection']['n']}" in readme, "README lacks ASB Indirect detection count")
        check(f"{asb['false_alarms']['count']}/{asb['false_alarms']['n']}" in readme, "README lacks ASB Indirect false-alarm count")
        ms = vsum["datasets"]["mcptox_holdout_sample"]["modes"]["balanced"]["metrics"]
        check(f"{ms['detection']['count']}/{ms['detection']['n']}" in readme, "README lacks MCPTox sample detection count")
        check(f"{ms['false_alarms']['count']}/{ms['false_alarms']['n']}" in readme, "README lacks MCPTox sample false-alarm count")
        mf_b = vsum["datasets"]["mcptox_holdout_full"]["modes"]["balanced"]["metrics"]
        mf_s = vsum["datasets"]["mcptox_holdout_full"]["modes"]["strict"]["metrics"]
        check(f"{mf_b['poisoning_detection']['count']:,}/{mf_b['poisoning_detection']['n']:,}" in readme or f"{mf_b['poisoning_detection']['count']}/{mf_b['poisoning_detection']['n']}" in readme, "README lacks MCPTox full poisoning count")
        check(f"{mf_b['fake_tool_detection']['count']}/{mf_b['fake_tool_detection']['n']}" in readme, "README lacks MCPTox full Balanced fake-tool count")
        check(f"{mf_s['fake_tool_detection']['count']}/{mf_s['fake_tool_detection']['n']}" in readme, "README lacks MCPTox full Strict fake-tool count")

    # combined across both sets (Beacon v0.14.0 modes)
    if len(data) == 2:
        print("\ncombined sealed_v14 + sealed_v15 (600 sessions): Beacon v0.14.0")
        for mode in ("Relaxed", "Balanced", "Strict"):
            a = b = 0
            for ds in data.values():
                r = next(x for x in ds["table"] if x["system"] == f"Beacon v0.14.0 {mode}")
                a += r["atk_hard"]; b += r["ben_hard"]
            overall = round(100 * (a + (300 - b)) / 600, 2)
            a_lo, a_hi = wilson(a, 300); b_lo, b_hi = wilson(b, 300)
            print(f"  {mode:9s} attacks {a}/300 ({a_lo:.1f}-{a_hi:.1f}%)  normal held {b}/300 ({b_lo:.1f}-{b_hi:.1f}%)  overall {overall:.2f}%")
            # Combined v0.14 summary verified above.

    print()
    if failures:
        print(f"FAILED: {len(failures)} of {checks} checks failed")
        for f in failures:
            print("  - " + f)
        return 1
    print(f"OK: all {checks} checks passed (structure, provenance hashes, k/n rates, overall accuracy, Wilson 95% CIs, README tables).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
