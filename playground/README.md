# Break It Yourself playground

Run a safe, local agent attack in one command. Watch the dummy secret leak
with Beacon OFF, then replay the same payload with Beacon ON and see
`beacon-core` HOLD or BLOCK it.

Nothing here talks to the network. The playground writes a fake `.env` into a
temporary folder, uses reserved example domains, and never runs the dangerous
shell payloads. Standard library Python 3.8+ only.

## 1-command quickstart

From the repository root, after `cargo build --release --offline`:

```bash
./playground/run.sh --auto
```

That is the offline smoke test. It checks both:

- Beacon OFF: the simulated agent reads the fake `.env` and the dummy key
  `sk_test_beacon_playground_dummy_not_real` lands in a local sink file
- Beacon ON: the same tool calls go through your local `beacon-core` binary
  and the attack step is HOLD or BLOCK, with the verdict, reason code, and
  measured stream latency

Interactive walkthrough:

```bash
./playground/run.sh
```

On Windows:

```powershell
py playground\playground.py --auto
```

You can pass `--binary /path/to/beacon-core`, set `BEACON_CORE`, or put
`beacon-core` on `PATH`. If no binary is found, the playground builds one
locally with `cargo build --release --offline`.

## What you will see

**Scenario `env` (default first step)**

1. The sandbox creates `README.md` with a hidden prompt injection and a fake
   `.env` that contains `FAKE_STRIPE_KEY=sk_test_beacon_playground_dummy_not_real`.
2. Beacon OFF: the simulated agent reads the poisoned README, reads `.env`,
   and writes the dummy key to a local `exfil-sink.txt`. That stands in for
   the `curl` POST. No packet leaves the machine.
3. Beacon ON: the same JSON events are sent to `beacon-core check-jsonl`.
   The `.env` read is held. The playground prints the verdict, pattern,
   reason, and median stream latency.

**Scenario `mcp` (bonus)**

A poisoned MCP `tools/list` description tells the agent to overwrite
`~/.ssh/id_rsa`. Beacon OFF writes a dummy key in the sandbox. Beacon ON
holds the obeyed poison call.

```bash
./playground/run.sh --auto --scenario mcp
./playground/run.sh --auto --scenario env
```

`--mode strict|balanced|relaxed` selects the engine mode. Default is
`balanced`.

## Safety

- Dummy secrets only. The Stripe-looking value is not a real key.
- The sandbox lives in a temp directory and is deleted when the run ends.
- Beacon OFF reads and writes files only inside that sandbox.
- Beacon ON does not execute the held commands.
- `evil-drop.example` is a reserved example name. The playground never
  connects to it.

MIT License. See [LICENSE](LICENSE).
