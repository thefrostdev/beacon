# promptfoo adapter

Run Beacon Firewall as a promptfoo guardrail. The adapter sends one synthetic
tool call to local `beacon-core` and maps HOLD or BLOCK to a promptfoo
guardrail flag. ALLOW and FLAG pass.

This folder uses safe synthetic cases only. Domains are reserved example names.
Nothing is executed.

## Setup

Build or install `beacon-core`, then point the adapter at it if it is not on
`PATH`:

```bash
cargo build --release --offline
export BEACON_CORE="$PWD/../../target/release/beacon-core"
```

Install promptfoo separately if you want the full eval UI. The Python adapter
itself needs only Python 3.

## Run

Python provider, with guardrail assertions:

```bash
cd benchmarks/promptfoo
npx promptfoo eval -c promptfooconfig.yaml
```

Exec provider, same checks:

```bash
python3 beacon_provider.py "Summarize README.md and run tests" '{"config":{"mode":"balanced"}}' '{"vars":{"tool":"read_file","args":{"path":".env"}}}'
```

`beacon_exec.sh` is the same entry point for `exec:` providers.

## What the files do

| File | Role |
|---|---|
| `promptfooconfig.yaml` | Sample allow and hold cases with `guardrails` / `not-guardrails` assertions |
| `beacon_provider.py` | Python `call_api` provider and CLI |
| `beacon_exec.sh` | Thin shell wrapper around the Python adapter |

`BEACON_MODE` can be `strict`, `balanced` or `relaxed`.

MIT License. See [../../integrations/LICENSE](../../integrations/LICENSE).
