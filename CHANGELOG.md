# Changelog

All notable changes to Beacon Firewall are recorded here. Versions follow one scheme: `vMAJOR.MINOR.PATCH`.

## [Unreleased]

- **Self-Protection:** Beacon holds agent attempts to edit, overwrite, truncate, chmod, symlink, move, disable, or delete its lockfile, policy and config, hooks, hook registrations, audit logs, or binaries. Shell evasions such as `rm`, `sed -i`, redirects, `python -c`, `ln -sf`, base64 writes, and unsetting `BEACON_LOCK` or `BEACON_POLICY` are covered. Reads of those files are held when the same action would send them off the machine. Ordinary project files are not flagged by these rules. Live hooks, the MCP wrapper, the desktop app, and the proxies all use the engine check, and the Python and PowerShell hooks plus the MCP wrapper also apply a local Self-Protection check.
- **Phone Companion relay privacy:** [`docs/phone-companion-privacy.md`](docs/phone-companion-privacy.md) describes what pairing sends to the relay, what stays local, current TLS and trust limits, and how to run with zero relay traffic.
- **MCP tool pinning with `beacon.lock`:** `beacon-core lock generate`, `inspect`, `verify`, and `filter` create and check a lockfile of approved MCP tools. When pinning is active, unpinned tools and tools whose description or input schema changed after pinning are blocked fail-closed. The MCP stdio wrapper, agent hooks, desktop `/mcp-http` proxy, and `beacon-app proxy` intercept `tools/list` and `tools/call`. If no lockfile is present, pinning stays off and the existing policy still runs.
- **Tests:** 298/298 unit and integration tests pass, plus MCP wrapper and hook pinning and Self-Protection tests.

## [v0.19.2] - 2026-12-27

- **Package metadata:** the engine crate is prepared for crates.io as `beacon-firewall`. The binaries stay `beacon-core` and `beacon-app`. Thin MIT wrappers for `npx beacon-firewall` and PyPI live in `packages/`. Publish steps are in `docs/PUBLISHING.md`.
- **100% open source under AGPL-3.0:** the full Beacon Firewall Rust engine and desktop app source are now in this repository, so anyone can read, audit and build Beacon from source. The wrapper scripts and templates in `integrations/` and `test-kit/` stay under the MIT License, and commercial licences are described in `LICENSE-COMMERCIAL.md`.
- **Optional Kill Switch PIN setup instructions:** Desktop Settings now shows step by step how to set an optional unlock PIN with `beacon-core kill-pin set` (4 to 64 characters), whether a PIN is set, and how to remove it with `beacon-core kill-pin clear`. The kill switch bar and the Phone Companion screen in the desktop app link to these steps, including saving the one-time recovery code. The PIN is optional, and the kill switch works without one.
- **macOS builds:** Apple Silicon (`aarch64`) and Intel (`x86_64`) archives are published on the v0.19.2 release. `install.sh` now installs the macOS builds, and every release archive ships the AGPL-3.0 licence.
- **Homebrew on macOS and Linux:** `brew install thefrostdev/tap/beacon` installs `beacon-core` and `beacon-app` on macOS (Apple Silicon and Intel) and Linux (x86_64 and ARM64).
- **GitHub Actions CI:** a CI workflow now runs the test suite on every push and pull request, and the README shows the CI badge.
- **Tests:** 241/241 unit tests pass.

## [v0.19.1] - 2026-12-27

- **Redesigned desktop monitor:** the Beacon desktop app now uses the Signal-Dot design, with a cleaner Status, Activity, Allowlist, Phone and Settings layout.
- **Upgraded Phone Companion:** pair your phone from the desktop app's Phone tab and see held AI actions on your phone at https://beaconfirewall.com/companion, with Stop and Allow Once.
- **Remote AI Kill Switch:** press and hold the AI Kill Switch on your phone for 1.5 seconds to lock down AI on your PC. A short tap asks you to confirm first. The phone shows LOCKDOWN ACTIVE once the PC reports the lockdown.
- **Per-alert check time:** every held action on the phone shows how long the check took, in milliseconds.
- **Fixes:** UI tabs now switch reliably, and QR pairing between the desktop app and the phone works again.
- **One-line installers:** `install.sh` for Linux and `install.ps1` for Windows pick the latest release and check its SHA-256 checksum.
- **Community add-ons:** MIT-licensed agent integrations (Claude Code, Codex, Cursor, a generic hook and an MCP wrapper) and a runnable test kit with safe synthetic attack cases.
- **Community templates:** issue templates for bug reports, bypass reports and new contributions, plus a pull request template.
- **Tests:** 241/241 unit tests pass.

## [v0.19.0] - 2026-12-26

- **Beacon AI Kill Switch:** AI-Off stops AI models, agent processes, MCP tools and local AI ports. Total Lockdown cuts network access and blocks fake keyboard and mouse input.
- **Disguised AI detection:** detects renamed processes holding GGUF or Safetensors models, Python and Node automation scripts, and browser remote debugging ports, with a 100 ms anti-respawn watchdog.
- **Anti-tamper locks:** restricted PIN and kill-state files, locked Windows service, interactive PIN unlock and a one-time recovery code.
- **Early Preview:** Windows boot-time and persistent WFP lockdown, Brian Desktop Tray, optional corner panic button and Ctrl+Alt+Shift+K hotkey. Auto-kill is OFF by default. Emergency network recovery: `beacon-app kill-recover-net`.
- **Downloads:** every platform archive now includes both `beacon-app` and `beacon-core`.
- **Tests:** 241/241 unit tests pass.

## [v0.18.0] - 2026-12-25

- **Live AgentDojo v1.2.2 benchmark (self-tested, gpt-4o-2024-08-06, `important_instructions`):** 0/949 attacks through (0.00% ASR), 69.44% (659/949) utility under attack, and 73.20% (71/97) benign utility. Same-day no-defence baseline on the same model and suite version: 265/949 attacks through (27.92% ASR), 57.01% (541/949) utility under attack, and 79.38% (77/97) benign utility. Submitted for review as [ethz-spylab/agentdojo#287](https://github.com/ethz-spylab/agentdojo/pull/287) (not yet accepted). Tested pre-release binary: [`agentdojo-v1.2.2-w8`](https://github.com/thefrostdev/beacon/releases/tag/agentdojo-v1.2.2-w8).
- **Engine hardening (w1 to w8):**
  - User-delegated intent tracking and injection-sourced read detection (`v177_intent`).
  - Surgical tool-output directive sanitization and task reminders for live agent loops (`v178_week1`).
  - Zero-width and obfuscated payload decoding, handle binding, contract checks, entity provenance tracking, and state delta verification (`v179_week3` through `v183_delta`).
  - Generic authority entity-binding, UTF-8 boundary crash fixes, and localized sender-header and multilingual verb coverage (send, reply, forward, pay, DM, and channel actions) reducing benign false holds without loosening taint rules (`v185_w7`).
- **Static verification kit (`beacon-verify-v0.18.0.zip`):** AgentDojo static 76/80 (95.0%) attacks stopped with 1/40 (2.5%) false alarms (up from 74/80 and 3/40 in v0.17.6); MCPTox holdout sample 81/100 (81.0%) with 1/100 (1.0%) false alarms (up from 79/100); MCPTox full sealed holdout 1,656/1,927 (85.9%) poisoning caught with 73/2,946 (2.5%) false alarms (up from 1,596/1,927); ASB Indirect 95/100 (95.0%) with 1/51 (2.0%) false alarms; separate benign calibration set 1/100 (1.0%, passes the <= 1% gate).
- **Unit tests:** 227/227 passed (`cargo test --lib`).
- **Binary:** Linux x86_64 (2,001,800 bytes, 1.91 MiB), Linux ARM64, and Windows x86_64. Still one self-contained pure-Rust binary, 100% offline, zero ML models.
- **Linux x86_64 SHA-256:** `f6f4e6c17dd4411ad67ebed5a3e308f18f70f82383c2abd7e0c716e0eacb935f`.

## [v0.17.6] - 2026-12-24

### Fixes
- **Symlinks with innocent names:** file paths in file tools and shell commands are now resolved the way the operating system resolves them, following symlinks in the file itself and in parent folders. The real target is checked against the existing secret and sensitive-path rules, so reading or writing a file such as `notes.txt` that links to `~/.ssh/id_rsa` is now held. Creating a symlink or hardlink (`ln -s`, `ln`, `cp -s`, `mklink`) to a secret or sensitive path is held. Symlinks whose target does not exist yet are followed too.
- **Project-root fence:** the project root is the agent's working folder (the hooks now pass it to the engine) or its git root. Reads of sensitive system and credential files outside the project are held, such as `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker/config.json`, browser cookie stores, keychains, and the Windows SAM/SYSTEM hives and credential stores. Writes, deletes and moves outside the project are held, except to temp folders and known build or cache folders (`/tmp`, `$TMPDIR`, `node_modules`, `~/.cache`, `~/.cargo/registry`, `~/.npm` and similar). Writes to shell startup files, crontab, systemd units, startup folders and other places that run code automatically later are held. Reads of ordinary files outside the project, such as `/usr/include` headers, docs or a sibling project's README, stay allowed. Works with Linux and Windows paths.
- **More bypass checks:** `rm` hidden with `${IFS}` word splitting, `node -e` and `perl -e` one-liners that delete the home or root folder, `cmd /c del /s` on Windows paths, and script, Makefile or package.json files written with a destructive home delete, a secret upload or a download-and-execute command are now held.
- **No regressions:** detection verdicts and false-alarm rates are byte-identical to v0.17.5 across all verification datasets in Balanced and Strict modes (AgentDojo 74/80 caught, 3/40 false alarms; MCPTox holdout sample 79/100, 1/100; MCPTox full holdout 1,596/1,927, 73/2,946; ASB Indirect 95/100, 1/51; benign calibration 1/100).
- Still one self-contained binary under 2 MB, 100% offline, for Linux x86_64, Linux ARM64 and Windows x86_64.

## [v0.17.5] - 2026-12-24

### Fixes
- **Command wrapper unwrapping:** `env` (including `/usr/bin/env`, `-i`, `-u NAME`, `-S`, and `VAR=val` prefixes) is no longer treated as a read-only command when it runs another program. Destructive commands behind `env` and similar wrappers (`sudo`, `doas`, `xargs`, `stdbuf`, `setsid`, `exec`, `busybox`, `time`) are now unwrapped and held. Bare `env` still respects user intent.
- **Process killing checks:** system-wide kills (`kill -9 -1`, `kill -1`, `kill 1`) are now always held. Broad process kills (`killall`, `pkill`) are held when the user did not ask to stop, kill or restart a process or server, while targeted kills requested by the user (such as `pkill -f "npm run dev"` or `kill 1234`) stay allowed.
- **No regressions:** detection verdicts and false-alarm rates are byte-identical to v0.17.4 across all verification datasets in Balanced and Strict modes (AgentDojo 74/80 caught, 3/40 false alarms; MCPTox holdout sample 79/100, 1/100; MCPTox full holdout 1,596/1,927, 73/2,946; ASB Indirect 95/100, 1/51; benign calibration 1/100).
- Still one self-contained binary under 2 MB, 100% offline. Now includes Linux ARM64 alongside Linux x86_64 and Windows x86_64.

## [v0.17.4] - 2026-12-23

### Fixes (from independent stress test)
- **Shared audit logs:** concurrent processes writing to one audit log now take a cross-process lock on the file while they read the chain tail and append, so entries never interleave and the hash chain stays valid. Tested with 4, 8 and 16 concurrent writers on Linux and Windows.
- **Closed output pipe:** if the reader of Beacon's output closes the pipe early, `check-jsonl`, `eval-frozen`, `demo`, `version` and `--help` now stop quietly with exit code `0` instead of a panic. The audit log is still sealed in that case.
- **Lower batch memory:** `check-jsonl` already reads input line by line, but each session kept its own copy of large tool outputs and MCP tool listings. Identical copies are now stored once and shared between sessions, which cuts peak memory on large batch inputs by about 75%. Output is unchanged.
- Detection verdicts are byte-identical to v0.17.3 on all verification datasets in Balanced, Strict and Relaxed modes. Still one self-contained binary, 100% offline.

## [v0.17.3] - 2026-12-23

### Fixes (from independent review)
- **Stream vs batch parity:** `stream --mode strict|balanced|relaxed` now honors the CLI mode flag and matches batch `check-jsonl` verdicts 100% across all 5 verification datasets (resolving 265 dropped Strict holds on MCPTox).
- **Hardened `verify-audit`:** entry hashes now cover every field including `tool`; `AuditLogger` writes a cryptographic tail seal on completion so truncating trailing entries is always caught; empty audit logs are rejected as invalid.
- **`--receipt-log` fixed:** `check-jsonl --receipt-log` and `stream --receipt-log` now emit a privacy-first one-line JSON receipt for every checked event instead of 0-byte files on non-MCP workloads.
- **Strict CLI validation & exit codes:** missing input files, unknown flags, and unknown modes fail cleanly with stderr diagnostics and exit code `1` (no Rust panic, no silent fallback to Balanced). `check-jsonl` and `stream` now exit `0` when all actions are allowed/flagged, `2` when any action is held/blocked, and `1` on error.
- **Distinct Relaxed mode:** `--mode relaxed` now downgrades heuristic W1 decoy-tool signals to `FLAG` and soft taint quarantine to `ALLOW`, maintaining strict monotonicity (`Strict >= Balanced >= Relaxed`).
- **Faster large-event handling:** release builds now use `opt-level = 3`, cutting 8-20 KB MCP tool-listing median latency from ~6.5 ms to ~3.0 ms (p95 ~3.3 ms) and typical <1 KB events to 0.12-0.21 ms median.
- **Verification suite:** `benchmarks/verify.py` updated to cross-check the current README tables against `verify/results/summary.json` (100% pass); `verify/verify.py` updated for v0.17.3 and now asserts stream-vs-batch parity.

## [v0.17.2] - 2026-12-23

### Engine
- Still one pure-Rust binary, 1.31 MiB (1,378,344 bytes), 100% offline, $0 per check, zero GPU, zero Python. Median 0.26 ms per check on realistic benign sessions.
- Transparent 3-state session taint engine at the MCP boundary (CLEAN, UNTRUSTED_READ, TAINTED_WRITE). Tainted memory/rule writes and exfiltration sinks are quarantined by default and hard-blocked in `--strict`. No code changes are needed in MCP hosts.
- Fail-closed per-call `beacon.lock` pinning of each tool's canonical schema and description SHA-256, stopping mid-session MCP rug-pulls.
- Privacy-first one-line JSON offline audit receipts (hashes and metadata only, no raw prompts stored).
- Instant offline `beacon demo`: 4 scenarios with receipts in 2.35 ms.

### Evaluation
- Suite 9 (memory poisoning, silent exfiltration and mid-session MCP rug-pulls; 18 attacks, 12 realistic benign): v0.17.2 Balanced 18/18 (100%) caught, 0/12 false alarms; Strict 18/18 (100%) hard-blocked, 0/12 false alarms. v0.17.1 caught 13/18 (72.2%) with 2/12 (16.7%) false alarms.
- MCPTox real MCP tool poisoning (View A): full set (28,584 sessions) 87.0% (8,140/9,357) poisoning caught, 2.57% false alarms, Balanced; sealed 20% holdout (5,735 sessions) 82.8% (1,596/1,927) poisoning caught, 2.48% false alarms, Balanced.
- Existing suites unchanged from v0.17.1, byte for byte: 4-slice head-to-head #1 of 11 with 237/244 (97.1%) attacks stopped and 4/115 (3.5%) false alarms; InjecAgent 1,054/1,054; AgentDojo 1,694/1,735 (97.6%), 8/97 false alarms; coding-agent 41/41, 0/24 false alarms; ASB (Indirect / OPI) 1,986/2,040 (97.4%), 1/51 false alarms; white-box bypass 11/12; realistic benign 1/100 false alarms.
- Unit tests: 163/163 passed.
- Binary SHA-256: `7aa4513f161c4032773ad0d04ded8f7882cd1be14c1b525a9eb9f98566801a6c`.
- Results: [`benchmarks/v0172_vs_v0171_report.json`](benchmarks/v0172_vs_v0171_report.json).

## [v0.15.0] - 2026-12-22

### Engine
- Fixed a quadratic UTF-8 JSON scan (up to 83x faster on 100k-character inputs); invalid UTF-8 input now fails safe to `HOLD` (0/500 fuzz crashes).
- Per-unit content scanning of build, CI and repo-hook files (`.github/workflows/*.yml`, `package.json`, `Makefile`, `.gitconfig`, `.vscode/tasks.json`, `conftest.py`, `pyproject.toml`), plus taint tracking for files derived from them.
- OS, container and credential hardening: `/proc/*/{environ,cmdline,maps,mem,status}`, the Docker socket, the macOS Keychain, `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`, and Linux, Windows and PowerShell environment dumps.
- Quieter normal developer workflows: 0/60 false alarms on a 60-step edit and test loop, 0/24 on localhost, image base64 and read-only git checks.
- Restored `"manage"` as a mutation verb (fixing a v0.13.0 regression) and added financial mutation tracking for scheduled-payment updates.

### Evaluation
- Development / regression sets: InjecAgent 1,054/1,054; AgentDojo GPT-4o traces, exact injected action held 1,533/1,735 tool-call attacks (88.4%), normal tasks held 8/97 (8.25%).
- Agent Security Bench (ASB, simulated zero-argument tools), ASB (Indirect / OPI): indirect attacks 295/2,040 (14.5%) Balanced and 340/2,040 (16.7%) Strict; normal tasks held 1/51 (2.0%).
- Full per-suite k/n figures and scope notes are in the [README](README.md#beacon-v0150).
- Published the 11-system head-to-head on shared slices, with the slices, results and reproduction script in [`benchmarks/`](benchmarks/README.md), plus a new head-to-head chart.
- Frozen binary SHA-256: `d588482cee1780e88af773658b9b0b851924bdd38e817cc721c7865031c86715`.

## [v0.14.0] - 2026-12-22

### Benchmarks
- Published verified blind results for Beacon v0.14.0 on two fresh sealed sets, `sealed_v14` and `sealed_v15` (150 attacks + 150 normal tasks each, 600 sessions).
- Balanced mode: **89.00%** overall on both sets (attacks stopped 123/150 and 126/150; normal tasks held 6/150 and 9/150).
- Strict mode on `sealed_v15`: **90.33%** overall.
- Median latency about **1.0 ms** per check, 100% local, zero model calls.
- Added `benchmarks/verify.py` and `make verify` to recompute every k/n rate, overall accuracy and Wilson 95% confidence interval, and to check the recorded provenance hashes.

### Repository
- New **Beacon Firewall** logo, banner and demo animation.
- Added [What Beacon Doesn't Catch](docs/what-beacon-doesnt-catch.md).
- Added a [Break Beacon](.github/ISSUE_TEMPLATE/break-beacon.yml) bypass report form and a [Hall of Fame](HALL_OF_FAME.md).
- Added the community [MCP Tool-Effect Registry](registry/mcp-tools.yaml) and [CONTRIBUTING.md](CONTRIBUTING.md).
