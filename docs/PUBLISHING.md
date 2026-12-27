# Publishing Beacon Firewall packages

This runbook lists the verification and publish commands for npm, crates.io, and PyPI. Nothing in this repository publishes automatically. Publish only after you have reviewed the package contents.

Do not publish until you intend to. The commands below are for the maintainer.

Current package version: `0.19.2`. Keep the npm, crates.io, and PyPI versions aligned with the engine version.

## npm (`beacon-firewall`)

The npm package lives in `packages/npm`. It has zero external dependencies and exposes `npx beacon-firewall`.

Verify:

```bash
cd packages/npm
npm test
npm pack --dry-run
```

Confirm the dry-run listing includes `bin/`, `lib/`, `share/`, `README.md`, and `LICENSE`, and excludes `test/`.

Publish:

```bash
cd packages/npm
npm test
npm pack --dry-run
npm publish --access public
```

Then check:

```bash
npx beacon-firewall help
```

## crates.io (`beacon-firewall`)

The crate lives in `engine/`. The crates.io package name is `beacon-firewall`. The library crate name stays `beacon_core`. The binaries stay `beacon-core` and `beacon-app`. The crate has zero external dependencies and is licensed AGPL-3.0-only.

Verify:

```bash
cargo test --offline
cargo package --list -p beacon-firewall
cargo package --offline -p beacon-firewall
```

`cargo package --list` should include `Cargo.toml`, `README.md`, `LICENSE`, `src/`, and `packaged/`.

Publish:

```bash
cargo test --offline
cargo package --offline -p beacon-firewall
cargo publish -p beacon-firewall
```

`beacon-core` is already taken on crates.io, which is why this crate uses the `beacon-firewall` name.

## PyPI (`beacon-firewall`)

The Python package lives in `packages/pypi`. It has zero external dependencies and wraps the MIT hook and MCP wrapper.

Verify:

```bash
python3 -m unittest discover -s packages/pypi/tests -v
python3 -m pip wheel ./packages/pypi --no-deps -w /tmp/beacon-firewall-wheel
python3 -m pip install --no-deps /tmp/beacon-firewall-wheel/beacon_firewall-0.19.2-py3-none-any.whl
beacon-firewall help
```

If `build` is available:

```bash
python3 -m build packages/pypi
```

Publish:

```bash
python3 -m unittest discover -s packages/pypi/tests -v
python3 -m build packages/pypi
python3 -m twine upload packages/pypi/dist/*
```

## After publishing

- Tag the GitHub release if the engine version changed.
- Keep `SHA256SUMS.txt` on the GitHub Release. The npm and PyPI wrappers refuse a download when the checksum file or asset entry is missing.
