# Inspect AI approver

Use Beacon Firewall as an Inspect AI approval policy. Before a tool call runs,
`beacon_approver.py` sends the call to local `beacon-core`. ALLOW and FLAG
approve the call. HOLD and BLOCK reject it. If the engine cannot run, the call
is rejected.

This adapter uses safe synthetic cases in the unit tests. Nothing is executed.

## Setup

Build or install `beacon-core`. Install Inspect AI in the environment that runs
your eval.

```bash
cargo build --release --offline
export BEACON_CORE="$PWD/../../target/release/beacon-core"
pip install inspect-ai
```

## Use in an eval

```python
from inspect_ai import Task, eval
from beacon_approver import beacon_approver
from inspect_ai.approval import ApprovalPolicy

eval(
    Task(...),
    approval=[ApprovalPolicy(beacon_approver(mode="balanced"), tools="*")],
)
```

`BEACON_MODE` can be `strict`, `balanced` or `relaxed`. `BEACON_CORE` points at
the binary if it is not on `PATH`.

## Unit tests

The tests call `beacon-core` with synthetic tool calls. Inspect AI is optional
for the unit tests.

```bash
python3 integrations/inspect-ai/test_beacon_approver.py
```

MIT License. See [LICENSE](LICENSE).
