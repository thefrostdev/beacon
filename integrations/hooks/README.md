# Shared hook scripts

`beacon_hook.py` is the Linux hook. `beacon_hook.ps1` is the Windows hook.
Both are plain scripts with no extra packages.

They are the same scripts published with the Beacon v0.19.0 setup guides.
The agent folders copy them into place.

The hook reads one JSON event on stdin from the agent, builds a JSONL session,
and runs:

```bash
beacon-core check-jsonl <session>.jsonl --mode balanced
```

ALLOW and FLAG let the call continue. HOLD and BLOCK stop it, or ask the user
when the agent supports that.

If `BEACON_LOCK` is set, or `./beacon.lock` exists, the hook passes `--lock` to
`beacon-core`. MCP tools must then match a pin. Native tools such as `Bash` and
`Read` keep the normal Beacon policy. See [docs/beacon-lock.md](../../docs/beacon-lock.md).

MIT License. See [../LICENSE](../LICENSE).
