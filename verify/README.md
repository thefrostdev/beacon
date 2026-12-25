# Beacon Firewall v0.17.6 verification kit

This kit lets anyone recompute the published Beacon Firewall v0.17.6 benchmark numbers from scratch, without any Beacon source code. It contains the compiled Beacon v0.17.6 program, the frozen public test sets with their labels, the scoring script, and the reference results.

## Run it

Needs Linux x86_64, Python 3.8 or newer, and nothing else (standard library only).

    ./run.sh --quick     # the three public samples, about 5 seconds
    ./run.sh             # adds the full MCPTox sealed holdout, about 1.5 minutes

The script exits with code 0 only if every checksum, every verdict and every number matches the published results.

## What it checks

1. The SHA-256 of the Beacon binary equals 1f28a4c4955d387e48924b0ff9588bfe5a0fdc4a184c7bb58607db7c776457dc (also listed in SHA256SUMS.txt).
2. The SHA-256 of every file in datasets/ matches datasets/SHA256SUMS.txt.
3. Beacon runs in Balanced mode (default) and Strict mode on every set.
4. Detection, false alarms and 95% Wilson score intervals are recomputed.
5. The fixed false-alarm budget of at most 1% is checked on the separate benign_100 calibration set.
6. Every fresh verdict is compared line by line with results/*.verdicts.jsonl.gz, and every number with results/summary.json.

## Published numbers (Beacon v0.17.6, Balanced mode)

| Test set | Attacks detected | False alarms |
|---|---|---|
| AgentDojo static traces (frozen sample) | 74/80 (92.5%) | 3/40 (7.5%) |
| MCPTox sealed holdout, 200-session sample | 79/100 (79.0%) | 1/100 (1.0%) |
| MCPTox sealed holdout, full (poisoning) | 1,596/1,927 (82.8%) | 73/2,946 (2.5%) |
| ASB Indirect (OPI) sample | 95/100 (95.0%) | 1/51 (2.0%) |
| benign_100 calibration set (separate) | n/a | 1/100 (1.0%) |

Strict mode gives the same numbers except on MCPTox, where false alarms are 4/100 on the sample and 156/2,946 on the full holdout.

## If the binary is not in bin/

The kit ships the binary in bin/. If it is missing, the script tries to download it from https://beaconfirewall.com/downloads/ and checks its SHA-256 before running anything. You can also pass your own copy: ./run.sh --binary /path/to/beacon-core.

## Files

| Path | What it is |
|---|---|
| run.sh, verify.py | The one-command check and the scoring script |
| bin/beacon-core-v0.17.6-linux-x86_64 | Compiled Beacon v0.17.6 program (Linux x86_64) |
| SHA256SUMS.txt | SHA-256 of the binary |
| datasets/*.events.jsonl.gz | Frozen public test sessions, one event per line |
| datasets/*.labels.json | Session labels (attack or benign) used for scoring |
| datasets/SHA256SUMS.txt | SHA-256 of every dataset and label file |
| results/*.verdicts.jsonl.gz | Reference verdict for every event |
| results/summary.json | Reference counts, rates, Wilson intervals and the false-alarm gate |
| METHODOLOGY.md | How the sets were built and how scoring works |

## Licence

Beacon Firewall is free to use. The test sets come from the public AgentDojo, MCPTox and Agent Security Bench projects and keep their own licences.
