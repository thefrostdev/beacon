# Community integrations

These folders are open-source community integrations for Beacon Firewall.
They are licensed under the MIT License in [LICENSE](LICENSE).

Beacon Firewall is 100% open source under the [AGPL-3.0 licence](../LICENSE).
The wrapper scripts and templates in `integrations/` and `test-kit/` are licensed
under the MIT License, and commercial licences are available in
[LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md).

| Folder | What it sets up |
|---|---|
| [claude-code](claude-code/) | Claude Code hooks and plugin manifest |
| [cursor](cursor/) | Cursor hooks and plugin manifest |
| [codex](codex/) | OpenAI Codex CLI hooks |
| [mcp-wrapper](mcp-wrapper/) | A stdio MCP wrapper that checks `tools/list` and `tools/call` with `beacon-core`, and enforces `beacon.lock` when pinning is active |
| [custom-agent-template](custom-agent-template/) | A runnable starter for wrapping your own agent, with optional custom rules |
| [inspect-ai](inspect-ai/) | Inspect AI approver backed by `beacon-core` |
| [hooks](hooks/) | The shared hook scripts used by the agent setups |

Each agent setup calls the same hook, which runs:

```bash
beacon-core check-jsonl <session>.jsonl --mode balanced
```

`BEACON_MODE` can be `strict`, `balanced` or `relaxed`. `BEACON_CORE` points at the binary if it is not next to the hook, in `~/.beacon`, or on `PATH`. `BEACON_LOCK` points at `beacon.lock`. If `./beacon.lock` exists, hooks and the MCP wrapper turn pinning on. See [docs/beacon-lock.md](../docs/beacon-lock.md).

Download the engine from [beaconfirewall.com/download](https://beaconfirewall.com/download).
