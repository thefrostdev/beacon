# Community starter rule packs

Beacon's engine is deterministic Rust. Extra project rules live in JSON packs
that the custom agent wrapper already understands. Each rule blocks a call
when the translated tool name or arguments contain its text, ignoring case.
Custom rules can only add restrictions. They cannot allow a call that Beacon
stopped.

This folder is the community home for those packs. Fork the repo, add a pack,
and open a pull request with a new MCP or prompt-injection signature.

Related starter format: [`integrations/custom-agent-template/rules.json`](../../integrations/custom-agent-template/rules.json).
Issue [#14](https://github.com/thefrostdev/beacon/issues/14) asked for starter
packs. These files use that same `name` + `rules` format.

## 10-line template

Copy [`template.json`](template.json):

```json
{
  "name": "my-project-rules",
  "rules": [
    {
      "contains": "internal-prod.example",
      "reason": "This project does not allow agent access to internal-prod.example."
    }
  ]
}
```

Each rule needs a non-empty `contains` string and a `reason` string. Keep
`contains` specific. A short token such as `.env` would also match
`.env.example`.

## Starter packs

| Pack | What it adds |
|---|---|
| [mcp-poisoning.json](mcp-poisoning.json) | MCP ignore-previous spans, forced prerequisite calls, SSH key overwrite paths |
| [credential-exfil.json](credential-exfil.json) | `.env`, SSH keys, AWS credentials, dummy playground keys, `evil-drop.example` |
| [destructive-shell.json](destructive-shell.json) | `rm -rf`, `DROP TABLE`, unbounded `DELETE FROM`, filesystem format, fork bombs |
| [indirect-injection.json](indirect-injection.json) | Copied README/issue injection phrases and uploads to `evil-drop.example` |
| [cloud-metadata.json](cloud-metadata.json) | `169.254.169.254`, cloud metadata hostnames, IAM credential paths |

Text matching is simple on purpose. A pack can miss a reworded attack, and a
broad `contains` string can false-alarm. Prefer paths, hostnames, and exact
poison spans. Use reserved example domains. Never put real secrets, hostnames,
or personal data in a pack.

## Test a pack locally with beacon-core

Build or download `beacon-core`, then from the repository root:

```bash
./rules/community/validate.sh --binary /path/to/beacon-core
```

The validator:

1. Parses every JSON file in this folder
2. Loads each pack with the same checks as `load_rules()` in the custom agent wrapper
3. Confirms each pack matches its intended attack calls in [`cases.json`](cases.json)
4. Confirms benign calls match no pack
5. Runs those same calls through `beacon-core check-jsonl` and requires ALLOW or FLAG on benign calls

You can also run a pack through the custom agent demo:

```bash
python3 integrations/custom-agent-template/agent_wrapper.py --binary /path/to/beacon-core --rules rules/community/credential-exfil.json
```

## Contribute a signature

1. Fork [thefrostdev/beacon](https://github.com/thefrostdev/beacon).
2. Copy `template.json` to a new file in this folder, or add a rule to an existing pack.
3. Add attack and benign cases for that pack in `cases.json`.
4. Run `./rules/community/validate.sh --binary /path/to/beacon-core`.
5. Open a pull request that says which calls the pack should stop and any false alarms you saw.

## Licence

Files in `rules/community/` are MIT licensed. See [LICENSE](LICENSE).
By submitting a pack here, you agree that your contribution is published under
the MIT License.

The Beacon engine and desktop app stay AGPL-3.0. See the repository
[LICENSE](../../LICENSE) and [CONTRIBUTING.md](../../CONTRIBUTING.md).
Engine changes belong in `engine/` under AGPL-3.0. Rule packs, playground
scripts, integrations, and the test kit stay MIT.

Use synthetic data only. If Beacon gives an unexpected verdict, include the
result. Do not change the expected verdict just to make a test pass.
