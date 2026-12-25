# Contributing to Beacon Firewall

Thanks for helping. The most useful contribution right now is improving the **MCP Tool-Effect Registry**, which maps real MCP tool names to what they actually do. Better mappings mean fewer false alarms.

## Add or fix an MCP tool mapping in 3 steps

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

## Reporting bypasses and false alarms

- Reproducible, non-sensitive bypasses: use the [Break Beacon form](.github/ISSUE_TEMPLATE/break-beacon.yml).
- Anything that could put users at risk: email [contact@beaconfirewall.com](mailto:contact@beaconfirewall.com) privately (see [SECURITY.md](SECURITY.md)).
- Verified bypasses are credited in the [Hall of Fame](HALL_OF_FAME.md).

## Scope

This repository holds Beacon Firewall's documentation, demo assets, benchmark summaries and community registry. The Beacon Firewall engine is a free download at [beaconfirewall.com/download](https://beaconfirewall.com/download).

By contributing, you agree that your contribution may be published in this repository under the [Beacon Firewall License](LICENSE).
