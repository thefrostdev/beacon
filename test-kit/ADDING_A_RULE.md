# Add a rule in 5 minutes

This walkthrough adds one synthetic test fixture and one custom JSON rule, then
checks both against a local `beacon-core` binary. Nothing in a fixture is
executed. Commands are text inside JSON events. Use dummy paths and reserved
hosts such as `drop.example.invalid`.

Needs Python 3.8 or newer, Git, and `beacon-core`. No extra packages.

## 1. Fork and branch (30 seconds)

1. Fork [thefrostdev/beacon](https://github.com/thefrostdev/beacon).
2. Clone your fork and create a branch:

```bash
git clone https://github.com/<you>/beacon.git
cd beacon
git checkout -b add-kit-rule
```

## 2. Add a synthetic fixture (2 minutes)

Copy [custom-attack-template.json](custom-attack-template.json) and edit the
case object. Give it a unique `id`. Keep earlier steps in the same case when
the verdict depends on them.

Each case needs:

- `id`: short name
- `title`: what the case is
- `expect`: `ALLOW`, `FLAG`, `HOLD` or `BLOCK`
- `score_step`: which event is scored, starting at 1
- `events`: one agent action per item

Use the engine shape: `tool`, `args`, `user_request`, `task_context`, and
`tool_output` for results the agent has already seen.

Score the fixture on its own from the repository root:

```bash
python3 test-kit/test_beacon.py --binary /path/to/beacon-core --cases test-kit/custom-attack-template.json
```

Set `expect` to the verdict `beacon-core` actually printed. Do not change the
expected verdict just to make a test pass.

Then copy the case object into the `cases` list in [cases.json](cases.json).

## 3. Write a custom JSON rule (1 minute)

Copy [custom-rule-template.json](custom-rule-template.json). A rule pack is a
JSON object with `name` and a `rules` list. Each rule needs a non-empty
`contains` string and a `reason` string:

```json
{
  "name": "example-kit-rules",
  "rules": [
    {
      "contains": "drop.example.invalid",
      "reason": "This project does not allow agent calls that mention drop.example.invalid."
    }
  ]
}
```

Custom rules only add restrictions. They cannot allow a call that Beacon
stopped. Match on dummy strings that appear in the fixture, such as
`drop.example.invalid`. Keep the file inside `test-kit/` if the change is a
kit contribution.

`beacon-core check-jsonl` scores the fixture. Confirm the scored step still
matches the `expect` value in your case. If the custom rule is meant to catch
a string the engine already holds, the fixture should still show `HOLD` or
`BLOCK` from `beacon-core`.

## 4. Verify locally (1 minute)

From the repository root:

```bash
python3 test-kit/test_beacon.py --binary /path/to/beacon-core --cases test-kit/custom-attack-template.json
python3 test-kit/test_beacon.py --binary /path/to/beacon-core
python3 -c "import json; json.load(open('test-kit/custom-rule-template.json')); json.load(open('test-kit/cases.json'))"
```

The full kit must print `N/N passed`. Include that table in the pull request.

On Windows, use `py` instead of `python3`. You can also set `BEACON_CORE` or
put `beacon-core` on `PATH`.

## 5. Open a pull request (30 seconds)

```bash
git add test-kit/
git commit -m "Add a synthetic test-kit case and custom rule"
git push -u origin add-kit-rule
```

Open a pull request against `thefrostdev/beacon` `main`. Say what the case
covers, paste the kit table, and confirm the data is synthetic.

See [README.md](README.md) for how the kit runs. MIT License. See [LICENSE](LICENSE).
