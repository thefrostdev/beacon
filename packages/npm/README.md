# beacon-firewall

Zero-dependency Node.js CLI for [Beacon Firewall](https://github.com/thefrostdev/beacon). Run it with:

```bash
npx beacon-firewall
```

Beacon Firewall is an offline, deterministic firewall for AI agent tool calls. This package finds a local `beacon-core` binary, or downloads the matching official GitHub Release asset and checks it against `SHA256SUMS.txt`. After that, every check stays on this machine.

The wrapper is MIT licensed. The engine it runs is AGPL-3.0.

## Quick start

```bash
npx beacon-firewall install
npx beacon-firewall demo
npx beacon-firewall setup cursor /path/to/your/project
npx beacon-firewall setup claude-code /path/to/your/project
npx beacon-firewall setup codex
```

MCP stdio servers:

```bash
npx beacon-firewall mcp --user-goal "Help me with my project files" -- python3 /path/to/mcp_server.py
```

Pass any `beacon-core` command through:

```bash
npx beacon-firewall version
npx beacon-firewall check-jsonl actions.jsonl --mode balanced
npx beacon-firewall stream --mode balanced
npx beacon-firewall lock generate tools-list.json --out beacon.lock
```

## Commands

| Command | What it does |
|---|---|
| `help` | Show usage |
| `version` | Print the wrapper version and the engine version when `beacon-core` is present |
| `which` | Print the `beacon-core` path |
| `install` | Download the official GitHub Release for this package version and verify SHA-256 |
| `setup claude-code <project>` | Copy the Claude Code hook and settings from `integrations/claude-code` |
| `setup cursor <project>` | Copy the Cursor hook and `hooks.json` from `integrations/cursor` |
| `setup codex` | Copy the Codex hook into `~/.codex` |
| `hook <host>` | Run the shared MIT hook for `claude`, `cursor`, `codex`, `gemini`, `goose` or `qwen` |
| `mcp ...` | Run the MIT MCP wrapper in front of a stdio server |
| `demo`, `check-jsonl`, `stream`, ... | Pass through to `beacon-core` |

## Binary lookup

The CLI looks for `beacon-core` in this order:

1. `BEACON_CORE`
2. `PATH`
3. `BEACON_INSTALL_DIR`
4. `~/.beacon/bin`, `~/.beacon`, `~/.local/bin`
5. `%LOCALAPPDATA%\Beacon` on Windows
6. `./target/release/beacon-core` in the current folder

If none of those exist, `install` downloads:

`https://github.com/thefrostdev/beacon/releases/download/v<version>/beacon-v<version>-<platform>.tar.gz`

and requires a matching line in that release's `SHA256SUMS.txt`. A missing or wrong checksum stops the install.

## Environment

- `BEACON_CORE`: path to an existing `beacon-core` binary
- `BEACON_VERSION`: release version to download (default: this package version)
- `BEACON_INSTALL_DIR`: folder for downloaded binaries (default: `~/.beacon/bin`)
- `BEACON_SKIP_DOWNLOAD=1`: disable downloads
- `BEACON_MODE`: `strict`, `balanced` (default) or `relaxed`

## Tests

```bash
npm test
npm pack --dry-run
```

The tests run offline with the Node.js test runner.

## License

MIT. See [LICENSE](LICENSE). Engine source: [github.com/thefrostdev/beacon](https://github.com/thefrostdev/beacon).
