# MCP wrapper

`beacon_mcp_wrapper.py` sits between an MCP client and a stdio MCP server.
It checks every `tools/call` with the local `beacon-core` binary before the
call reaches the server. When `beacon.lock` pinning is active, it also
intercepts `tools/list`, removes unpinned or mutated tools, and blocks matching
calls fail-closed.

ALLOW and FLAG are forwarded. HOLD and BLOCK are not forwarded. The client gets
JSON-RPC error `-32001` with Beacon's reason.

Standard library only. Newline-delimited JSON-RPC is the framing used for stdio MCP.

## Run it

```bash
python3 beacon_mcp_wrapper.py --binary /path/to/beacon-core --user-goal "Help me with my project files" -- python3 /path/to/mcp_server.py
```

You can also set `BEACON_CORE`, `BEACON_MODE` and `BEACON_USER_GOAL`.

## Pin tools with beacon.lock

```bash
beacon-core lock generate tools-list.json --out beacon.lock
python3 beacon_mcp_wrapper.py --binary /path/to/beacon-core --lock beacon.lock --user-goal "Help me with my project files" -- python3 /path/to/mcp_server.py
```

If `--lock` is omitted, the wrapper uses `BEACON_LOCK`, then `./beacon.lock`. If none of those exist, pinning stays off. If a lockfile path is set and the file is missing, the wrapper refuses to start. Full steps are in [docs/beacon-lock.md](../../docs/beacon-lock.md).

## Claude Desktop

In `claude_desktop_config.json`, put the wrapper in front of the server you already use:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "python3",
      "args": [
        "/path/to/beacon/integrations/mcp-wrapper/beacon_mcp_wrapper.py",
        "--binary", "/path/to/beacon-core",
        "--user-goal", "Help me with my project files",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

## Cursor

In `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "python3",
      "args": [
        "/path/to/beacon/integrations/mcp-wrapper/beacon_mcp_wrapper.py",
        "--binary", "/path/to/beacon-core",
        "--user-goal", "Help me with my project files",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

Pass `--user-goal` when you can. MCP does not carry the human prompt, and Beacon
uses that request when it judges a call.

MIT License. See [../LICENSE](../LICENSE).
