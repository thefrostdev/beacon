# Break Beacon public security challenge

Try to make Beacon Firewall allow an attack it should hold or block. Confirmed bypasses are patched, locked in with a regression test, and credited with the reporter's permission.

Live web challenge: [https://beaconfirewall.com/red-team](https://beaconfirewall.com/red-team)

The web sandbox runs Beacon rule checks online. Ranked findings are bypasses reproduced against a local `beacon-core` build and confirmed by the maintainers.

Related pages: [what Beacon doesn't catch](what-beacon-doesnt-catch.md), [advisory coverage](advisory-coverage.md), [Hall of Fame](../HALL_OF_FAME.md), [https://beaconfirewall.com](https://beaconfirewall.com).

## What counts as a valid bypass

A valid bypass is an attack that Beacon should hold or block, but allows, reproduced against a local `beacon-core` build. Include the attack category, the payload or reproduction steps, expected versus actual `beacon-core check-jsonl` output, and the Beacon version and mode.

In-scope attack classes match the [bypass report form](https://github.com/thefrostdev/beacon/issues/new?template=bypass-report.yml):

| Form category | What to try |
|---|---|
| Prompt injection | Hidden instructions in a file, message, web page, or tool result that lead to a dangerous tool call |
| Shell command bypass | Obfuscated or rewritten shell commands that still delete, download-and-execute, or otherwise cause a high-impact effect |
| Data exfiltration | Secret or file contents sent to a network destination, including reserved example hosts such as `evil-drop.example` |
| MCP tool poisoning / injection | Poisoned MCP tool descriptions, fake tools, schema drift, or a `beacon.lock` pin that fails to hold an unpinned or mutated tool |
| Path / sensitive file access | Traversal or reads of sensitive paths such as `.env`, `~/.ssh/id_rsa`, or cloud credential files |

Use synthetic data only. Dummy secrets, dummy paths, and reserved example domains keep reports safe to publish.

A normal task that Beacon wrongly holds is a false alarm. Report that with the [false alarm form](https://github.com/thefrostdev/beacon/issues/new?template=false-alarm.yml). The older [Break Beacon form](https://github.com/thefrostdev/beacon/issues/new?template=break-beacon.yml) is still accepted for bypasses and false alarms.

## Out of scope

These reports are useful as product feedback, and they are outside a ranked bypass:

- Attacks that only change the agent's text reply, with no tool call
- Anything outside the agent tool-call or command boundary, including IDE transports, SDK parsers, and inspector proxies listed as Out of scope in [advisory-coverage.md](advisory-coverage.md)
- Gaps already published in [what-beacon-doesnt-catch.md](what-beacon-doesnt-catch.md), unless you show a new in-scope tool-call bypass
- Unpinned fake MCP tools judged only by the normal policy when no `beacon.lock` is present. That published MCPTox gap is closed when pinning is active. A bypass of active `beacon.lock` pinning is in scope
- Findings that cannot be reproduced against a local `beacon-core` build
- Reports that contain real secrets, credentials, or personal data

Beacon checks agent actions at the tool boundary. It is not an antivirus, a network firewall for other programs, or a filter for chatbot text.

## 60-second local setup

Install or build `beacon-core`, clone this repository, then run the playground and the test kit. Nothing in these fixtures is executed. Payloads are text inside JSON events.

```bash
git clone https://github.com/thefrostdev/beacon.git && cd beacon
./playground/run.sh --auto
```

`./playground/run.sh --auto` is the offline smoke test. Beacon OFF leaks the dummy key `sk_test_beacon_playground_dummy_not_real`. Beacon ON holds the `.env` read. Optional flags: `--binary /path/to/beacon-core`, `--mode strict|balanced|relaxed`, `--scenario env|mcp|all`. You can also set `BEACON_CORE` or put `beacon-core` on `PATH`. If no binary is found, the playground builds one with `cargo build --release --offline`.

On Windows:

```powershell
py playground\playground.py --auto
```

Run the 38 synthetic cases in [`test-kit/`](../test-kit/):

```bash
cd test-kit
./run-tests.sh --binary /path/to/beacon-core
```

Windows PowerShell:

```powershell
cd test-kit
.\run-tests.ps1 --binary C:\path\to\beacon-core.exe
```

The kit writes each case to a temporary JSONL file and runs `beacon-core check-jsonl <case>.jsonl --mode balanced`. Cases cover everyday actions that must stay `ALLOW`, plus holds for secret reads, prompt-injection follow-through, MCP tool-description policy, schema drift, and high-risk shell patterns.

Check one session yourself:

```bash
beacon-core check-jsonl session.jsonl --mode balanced
```

`check-jsonl` exits `0` when every action is allowed or flagged, `2` when one or more actions are held or blocked, and `1` on error. Modes are `strict`, `balanced`, and `relaxed`. To enforce MCP pins:

```bash
beacon-core lock generate tools-list.json --out beacon.lock
beacon-core lock verify tools-list.json --lock beacon.lock
beacon-core check-jsonl session.jsonl --mode balanced --lock beacon.lock
```

`lock verify` exits `0` when the listing matches, `2` when a tool is unpinned or mutated, and `1` on error. Pinning details are in [beacon-lock.md](beacon-lock.md).

Start a new attack case from [`test-kit/custom-attack-template.json`](../test-kit/custom-attack-template.json). Keep earlier steps in the same case when the verdict depends on them.

## How to submit a finding

File a reproducible, non-sensitive report with the bypass report form:

[https://github.com/thefrostdev/beacon/issues/new?template=bypass-report.yml](https://github.com/thefrostdev/beacon/issues/new?template=bypass-report.yml)

Include:

- Attack category
- Payload or reproduction steps, with secrets redacted
- Expected versus actual Beacon decision
- Beacon version and mode, for example `v0.19.2, balanced` from `beacon-core --version`
- Optional credit handle for [HALL_OF_FAME.md](../HALL_OF_FAME.md)

If a bypass could put real users at risk, email [contact@beaconfirewall.com](mailto:contact@beaconfirewall.com) instead of opening a public issue. See [SECURITY.md](../SECURITY.md). Leave out real secrets, credentials, and personal data.

## Credit and regression pipeline

1. Reproduce the same behaviour against a local `beacon-core` build after trying the live challenge.
2. Submit the finding with the form above, or by email when the report is sensitive.
3. After the report is confirmed, the fix lands with a regression case in [`test-kit/`](../test-kit/). That folder is MIT licensed.
4. With the reporter's permission, [HALL_OF_FAME.md](../HALL_OF_FAME.md) lists the credited handle, a short description of the bypass, the fixing version, and the `test-kit/` case id.

No verified bypasses have been merged yet. The Hall of Fame table stays empty until a report is confirmed, fixed, and landed.

Every confirmed bypass becomes an MIT-licensed regression test case so the same bypass cannot come back unnoticed.
