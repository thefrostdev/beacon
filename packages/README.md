# Packages

Thin wrappers that help people install and run Beacon Firewall.

| Folder | Registry | Package |
|---|---|---|
| [npm](npm/) | npm | `beacon-firewall` (`npx beacon-firewall`) |
| [pypi](pypi/) | PyPI | `beacon-firewall` |

The Rust crate lives in [`engine/`](../engine/) and is prepared for crates.io as `beacon-firewall`. The installed binaries stay `beacon-core` and `beacon-app`.

These wrapper packages are MIT licensed. The engine is AGPL-3.0.

Publish steps are in [docs/PUBLISHING.md](../docs/PUBLISHING.md). Do not publish from CI in this repository.
