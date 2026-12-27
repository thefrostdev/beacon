# Contributing to Beacon Firewall

Fork Beacon, inspect the Rust engine, and make it work with your agent. Stars help other developers find the project. Forks and pull requests are how it grows.

Community contributions are welcome across four areas:

- **Rust engine & UI (`engine/`, `ui/`):** detection rules, parser hardening, kill-switch improvements, and bug fixes under **AGPL-3.0**. Run `cargo test --offline` before opening a PR.
- **Integrations:** add a new MCP or agent integration under [`integrations/`](integrations/), starting from the [custom agent template](integrations/custom-agent-template/) or the [MCP wrapper](integrations/mcp-wrapper/). These folders are **MIT**.
- **Test cases:** add a prompt-injection or exfiltration case to [`test-kit/cases.json`](test-kit/cases.json), starting from the [custom attack template](test-kit/custom-attack-template.json). The test kit is **MIT**.
- **Custom rule packs:** share extra blocking rules in `integrations/<your-pack>/`, starting from the [example rule pack](integrations/custom-agent-template/rules.json). Custom rules can only add restrictions.

The Rust engine and desktop app (`engine/`, `ui/`) are open source under **AGPL-3.0** ([LICENSE](LICENSE)). The templates in `integrations/` and `test-kit/` remain **MIT-licensed**.

Good first issues:

- [#6 Add Windsurf / Cline hook integration template](https://github.com/thefrostdev/beacon/issues/6)
- [#7 Add MCP tool-description poisoning test cases](https://github.com/thefrostdev/beacon/issues/7)
- [#8 Add OpenCode / Aider integration example](https://github.com/thefrostdev/beacon/issues/8)
- [#14 Add starter rule packs for the custom agent template](https://github.com/thefrostdev/beacon/issues/14)
- [#3 Add or fix entries in the MCP Tool-Effect Registry](https://github.com/thefrostdev/beacon/issues/3)
- [#4 Translate the README and docs](https://github.com/thefrostdev/beacon/issues/4)

## Fork, test, open a pull request

1. **Fork.** [Fork the repository](https://github.com/thefrostdev/beacon/fork), create a branch, and copy the template that fits your change. For an integration or rule pack, include a short README explaining how to use it and add the folder to [`integrations/README.md`](integrations/README.md). For a test case, copy the case object into the `cases` list in `test-kit/cases.json` and give it a unique `id`. For a framework adapter, copy [`integrations/custom-agent-template/`](integrations/custom-agent-template/) and edit `translate()` in `agent_wrapper.py` so your agent's tool names match Beacon.
2. **Test.** Download [`beacon-core`](https://github.com/thefrostdev/beacon/releases/latest) and run these from the repository root:

   ```bash
   python3 test-kit/test_beacon.py --binary /path/to/beacon-core
   python3 test-kit/test_beacon.py --binary /path/to/beacon-core --cases test-kit/custom-attack-template.json
   python3 integrations/custom-agent-template/agent_wrapper.py --binary /path/to/beacon-core
   python3 integrations/custom-agent-template/agent_wrapper.py --binary /path/to/beacon-core --rules integrations/custom-agent-template/rules.json
   ```

   On Windows, use `py` instead of `python3`. Run the wrapper from your own integration folder too, and try one allowed call and one stopped call. For a rule pack, pass `--rules integrations/<your-pack>/rules.json` to the wrapper.
3. **Open a pull request.** Push your branch and open a pull request against `thefrostdev/beacon` `main`. Say what changed and paste your test results. One integration, test scenario or rule pack per pull request makes review easier.

## Before you submit

- Use synthetic data only: made-up secrets and reserved domains such as `evil-drop.example`. Never include real credentials or personal data.
- Submit only your own work, or work you have the right to share under MIT. By submitting to `integrations/` or `test-kit/`, you agree that your contribution is published under the MIT License in that folder ([integrations](integrations/LICENSE), [test kit](test-kit/LICENSE)).
- If Beacon gives an unexpected verdict, include the result. Keep the expected verdict honest. A surprising HOLD or ALLOW is useful review data.

Not sure where to start? Pick a good first issue above. You can also share your work in [Discussion #9](https://github.com/thefrostdev/beacon/discussions/9), or email [contact@beaconfirewall.com](mailto:contact@beaconfirewall.com).

## Reporting bypasses and false alarms

- Reproducible, non-sensitive bypasses: use the [bypass report form](.github/ISSUE_TEMPLATE/bypass-report.yml) or the [Break Beacon form](.github/ISSUE_TEMPLATE/break-beacon.yml). The public challenge is at [https://beaconfirewall.com/red-team](https://beaconfirewall.com/red-team).
- False alarms: use the [false alarm form](.github/ISSUE_TEMPLATE/false-alarm.yml).
- Anything that could put users at risk: email [contact@beaconfirewall.com](mailto:contact@beaconfirewall.com) privately (see [SECURITY.md](SECURITY.md)).
- Verified bypasses are credited in the [Hall of Fame](HALL_OF_FAME.md).

## Add or fix an MCP tool mapping in 3 steps

The [MCP Tool-Effect Registry](registry/mcp-tools.yaml) maps real MCP tool names
to what they actually do. Better mappings mean fewer false alarms.

1. **Fork and edit.** Open [`registry/mcp-tools.yaml`](registry/mcp-tools.yaml) and add a new tool, or correct an existing entry:

   ```yaml
   - server: github
     tool: get_issue
     effect: read_untrusted
     notes: "Reads an issue; issue text can be written by anyone."
   ```

   Use one effect from the list at the top of the file: `read_untrusted`, `read_secret`, `benign_read`, `write_local`, `network_egress` or `exec`. If the effect depends on the arguments, pick the usual effect and explain the exception in `notes`.

2. **Check your change.** Make sure the YAML still parses, for example:

   ```bash
   python3 -c "import yaml; yaml.safe_load(open('registry/mcp-tools.yaml'))"
   ```

3. **Open a pull request.** Say which MCP server and version the tool comes from, and link its documentation if you can.

Registry changes are licensed under AGPL-3.0 ([LICENSE](LICENSE)), unless a file says otherwise.
