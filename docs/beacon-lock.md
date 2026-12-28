# Pin MCP tools with beacon.lock

`beacon.lock` pins the MCP tools you have approved. When pinning is active, Beacon checks each tool name, description, and input schema against that file. Unpinned tools and tools whose description or schema changed after pinning are blocked fail-closed.

Pinning is off when no lockfile is found. Existing Beacon checks still run. Fake MCP tools are then judged only by the normal deterministic policy, which is the published MCPTox fake-tool gap.

## Generate a lockfile

Capture a trusted `tools/list` result from the MCP server, then pin it:

```bash
beacon-core lock generate tools-list.json --out beacon.lock
```

`tools-list.json` can be a JSON-RPC `tools/list` response, a `{"tools":[...]}` object, a bare tools array, or a text listing. `beacon-core lock generate -` reads the listing from stdin.

Each lockfile line is:

```text
tool_name sha256
```

The hash covers the tool name, the canonical input schema (or the text argument block), and the description.

## Inspect and verify

```bash
beacon-core lock inspect beacon.lock
beacon-core lock verify tools-list.json --lock beacon.lock
```

`lock verify` exits `0` when every listed tool matches a pin, `2` when a tool is unpinned or mutated, and `1` on error.

To drop unpinned or mutated tools from a listing:

```bash
beacon-core lock filter tools-list.json --lock beacon.lock
```

## Turn pinning on

Pinning is active when any of these is true:

- `beacon-core check-jsonl` or `beacon-core stream` is run with `--lock beacon.lock`
- `BEACON_LOCK` points at a lockfile
- `./beacon.lock` exists in the current working folder
- the MCP wrapper is started with `--lock beacon.lock`

If pinning is requested and the lockfile is missing or corrupt, MCP tool calls fail closed.

Native coding-agent tools such as `Bash`, `Read`, and `Write` keep the normal Beacon policy. MCP tools, including names that start with `mcp__`, must match a pin.

## What the live paths do

When pinning is active:

- The MCP stdio wrapper intercepts `tools/list`, removes unpinned or mutated tools, and blocks matching `tools/call` requests.
- Claude Code, Cursor, Codex, Gemini CLI, goose, and Qwen Code hooks pass `--lock` to `beacon-core` and mark MCP tool calls so the engine can enforce the lockfile.
- The desktop app `/mcp-http` proxy and `beacon-app proxy` filter `tools/list` responses and check `tools/call` against the lockfile.

A later description or schema change is a rug-pull. Beacon holds the call with `BEACON_LOCK_FAIL_CLOSED`. Inspect the listing with `beacon-core lock verify`. Regenerate `beacon.lock` only when the tool change is expected.

## check-jsonl

```bash
beacon-core check-jsonl session.jsonl --mode balanced --lock beacon.lock
```

A session that lists tools and then calls an unpinned or mutated MCP tool is held.
