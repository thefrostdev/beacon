# beacon-firewall

Python CLI for [Beacon Firewall](https://github.com/thefrostdev/beacon). The package has no third-party dependencies. It wraps the MIT-licensed hook and MCP wrapper from `integrations/` and runs the local `beacon-core` engine.

Install from a local checkout of this repository:

```bash
pip install ./packages/pypi
beacon-firewall help
beacon-firewall hook cursor
beacon-firewall mcp --user-goal "Help me with my project files" -- python3 /path/to/mcp_server.py
```

After the maintainer publishes the package, the same commands work with `pip install beacon-firewall`.

## Commands

| Command | What it does |
|---|---|
| `help` | Show usage |
| `version` | Print the wrapper version and the engine version when `beacon-core` is present |
| `which` | Print the `beacon-core` path |
| `install` | Download the official GitHub Release for this package version and verify SHA-256 |
| `setup claude-code <project>` | Copy the Claude Code hook and settings |
| `setup cursor <project>` | Copy the Cursor hook and `hooks.json` |
| `setup codex` | Copy the Codex hook into `~/.codex` |
| `hook <host>` | Run the shared MIT hook for `claude`, `cursor`, `codex`, `gemini`, `goose` or `qwen` |
| `mcp ...` | Run the MIT MCP wrapper in front of a stdio server |
| `demo`, `check-jsonl`, `stream`, `lock`, ... | Pass through to `beacon-core` |

The CLI looks for `beacon-core` through `BEACON_CORE`, `PATH`, `~/.beacon`, and `~/.local/bin`. If the binary is missing, `install` downloads the matching GitHub Release asset and checks `SHA256SUMS.txt`. After install, every check stays on this machine.

## Tests

```bash
python3 -m unittest discover -s packages/pypi/tests -v
```

## License

MIT. See [LICENSE](LICENSE). Engine source: [github.com/thefrostdev/beacon](https://github.com/thefrostdev/beacon).
