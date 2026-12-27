# beacon-firewall

Offline, deterministic prompt-injection and tool-call firewall for AI agents and MCP servers.

This crate builds two binaries:

- `beacon-core`: the command-line engine
- `beacon-app`: the desktop app and kill switch

The library crate name stays `beacon_core`.

`packaged/` holds the desktop UI files that `beacon-app` embeds. Those copies match `ui/` and `installer/beacon.ico` in the repository so the crate can build on its own.

## Build

```bash
cargo build --release --offline
cargo test --offline
```

The engine is pure Rust, runs 100% offline, and has zero external crate dependencies.

## Install from crates.io

After the crate is published:

```bash
cargo install beacon-firewall
beacon-core demo
```

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
