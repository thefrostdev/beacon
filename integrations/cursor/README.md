# Cursor

Put Beacon in front of Cursor agent tool calls, including shell, file and MCP tools.

This folder is also the Cursor plugin. The plugin manifest is
[`.cursor-plugin/plugin.json`](.cursor-plugin/plugin.json). Plugin hooks live in
[`hooks/hooks.json`](hooks/hooks.json) and call the same MIT hook script used by
the project installer. Install `beacon-core` first. The plugin does not download
or bundle the engine. Checks stay on the local machine.

## Plugin

Copy this folder to `~/.cursor/plugins/local/beacon-firewall`, or submit it to
the Cursor plugin directory. The plugin needs Python 3 and a local `beacon-core`
on `PATH`, in `~/.beacon`, or at `BEACON_CORE`. Plugin hooks run from the plugin
folder.

On Windows, keep using the project installer below. The plugin hooks call
`python3`.

## Linux

```bash
./install.sh /path/to/your/project /path/to/beacon-core
```

Or copy the files yourself:

```bash
mkdir -p /path/to/your/project/.cursor/hooks
cp ../hooks/beacon_hook.py /path/to/your/project/.cursor/hooks/
cp /path/to/beacon-core /path/to/your/project/.cursor/hooks/
cp hooks.json /path/to/your/project/.cursor/hooks.json
```

Project hooks run from the project root:

```json
{
  "version": 1,
  "hooks": {
    "beforeSubmitPrompt": [
      { "command": "python3 .cursor/hooks/beacon_hook.py cursor" }
    ],
    "preToolUse": [
      { "command": "python3 .cursor/hooks/beacon_hook.py cursor", "failClosed": true }
    ],
    "postToolUse": [
      { "command": "python3 .cursor/hooks/beacon_hook.py cursor" }
    ]
  }
}
```

`failClosed` means Cursor blocks the action if the hook crashes or times out.

## Windows

```powershell
.\install.ps1 C:\path\to\your\project C:\path\to\beacon-core.exe
```

See [hooks.windows.json](hooks.windows.json).

## What you should see

ALLOW and FLAG let the call run. HOLD or BLOCK denies the call and returns Beacon's reason.

Logs are under `~/.beacon/hook-sessions/cursor-*/beacon-hook.log`.

Full guide: [beaconfirewall.com/guides/cursor](https://beaconfirewall.com/guides/cursor)

MIT License. See [LICENSE](LICENSE) and [../LICENSE](../LICENSE).
