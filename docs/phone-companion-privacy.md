# Phone Companion relay privacy

This page describes what the optional Phone Companion sends, what stays on your computer, and how to run Beacon with no relay traffic. It matches the desktop implementation in `engine/src/companion_impl.rs`.

The Beacon engine, hooks, MCP wrapper, CLI, and kill switch do not use the relay. Relay traffic starts only after you pair a phone from the desktop app.

## What stays on your machine

These stay local:

- Tool-call checks, verdicts, and reason codes from `beacon-core` and `beacon-app`
- Prompts, full tool arguments, file contents, and session history used for those checks
- Hook session files under `~/.beacon/hook-sessions` (or `BEACON_STATE`)
- Desktop audit logs and the local UI at `http://127.0.0.1:<port>/`
- Kill switch state, PIN hash, and recovery code
- Pairing secrets on disk after pairing: `companion.json` in the Beacon data folder (`~/.beacon/companion.json` on Linux and macOS, `%APPDATA%\Beacon\companion.json` on Windows). On Unix the file is written with mode `0600`.

If you never pair a phone, the desktop app does not call the companion relay. `companion_worker` sleeps until a pairing exists.

## What crosses the relay

Pairing and later sync use HTTPS to the relay base URL. The default is `https://beaconfirewall.com`. You can override that with `BEACON_COMPANION_URL`.

When you pair, the desktop sends:

- `POST /api/companion/pair` with `deviceName`. The desktop builds that name from `COMPUTERNAME` or `HOSTNAME` and currently appends ` (Windows)`. If both variables are empty, the name is `Windows PC`.

The relay returns `deviceId`, a 64-character `token`, and `pairUrl`. The desktop stores those values in `companion.json`. If the relay omits `pairUrl`, the desktop builds `{base}/companion#device={deviceId}&token={token}`. The token sits in the URL fragment.

After pairing, a background thread talks to the relay about once a second while alerts are pending, and about every 2 seconds for kill-switch status. It sends:

| Relay call | Fields that leave the machine |
|---|---|
| `POST /api/companion/alerts` | `deviceId`, `toolName`, `summary` (the hold title), `commandPreview` (the hold target text), `verdict` (`HOLD`), `reason`, `latencyMs` |
| `GET /api/companion/alerts?deviceId=...&id=...&role=desktop` | `deviceId` and the alert id, plus the bearer token in headers |
| `POST /api/companion/decide` | `deviceId`, `alertId`, `decision` (`desktop` when the hold was cleared on the PC) |
| `POST /api/companion/status` | `deviceId`, `killed`, `killMode`, and when acknowledging a phone request: `handledSeq`, `killResult` |
| Heartbeat `GET /api/companion/alerts?deviceId=...&role=desktop` | `deviceId` and the bearer token |
| `POST /api/companion/unpair` | `deviceId` and the bearer token |

Authenticated calls send:

- `Authorization: Bearer <token>`
- `X-Device-Id: <deviceId>`

The phone page at `/companion` uses the same pairing token to list holds, send Stop or Allow Once, and request the AI Kill Switch.

A test alert from the Phone tab sends a fixed sample preview (`curl` of a synthetic SSH path). That sample is not a real key.

## What the phone can do

- See held actions that the desktop chose to relay: tool name, short title, target preview, reason, and check time
- Tap Stop or Allow Once. The desktop polls that decision and applies it locally
- Request Total Lockdown. The desktop runs the same local kill switch path as the desktop button, with trigger `phone`. The kill switch PIN is not sent to the relay. Unlock still happens on the PC with the PIN or recovery code

The relay does not receive your prompts, full file contents, PIN, or recovery code.

## Authentication, encryption, and trust boundary

Guarantees that the current code does provide:

- Relay calls use HTTPS through the system `curl` (`curl.exe` on Windows)
- After pairing, desktop relay calls carry the bearer token and device id
- Pairing material is stored in a private local file
- Local checks continue if the relay is down. A relay error is shown in companion status. It does not allow a held tool call by itself
- Unpairing deletes the local `companion.json` and stops further relay use from this desktop

Limits you should treat as current, not as future promises:

- There is no application-layer end-to-end encryption. TLS protects the hop to the relay. The relay operator can read the JSON bodies listed above, including hold titles, target previews, and reasons
- There is no certificate pinning. Trust is the system TLS stack used by `curl`
- Anyone who has the pair URL, including the token in the fragment, can open the phone companion for that device
- `BEACON_TEST_INSECURE_TLS=1` makes `curl` skip TLS verification. That flag is for tests. Do not set it in normal use
- On Windows, if `curl` fails with a certificate revocation error, the desktop retries once with `--ssl-no-revoke`
- The Phone Companion is optional. It is not required for offline enforcement

## Run Beacon with zero relay traffic

1. Do not pair a phone. Leave the desktop Phone tab unpaired.
2. If a phone was paired, use Unpair on the Phone tab. That removes `companion.json`.
3. Use the CLI, hooks, MCP wrapper, or desktop UI as usual. Those paths do not call the companion relay.
4. For a machine that must stay offline, do not open the pair URL and do not set `BEACON_COMPANION_URL`.

`BEACON_NO_PERSIST=1` also stops the desktop from queueing holds to the relay. That flag is used by test runs.

## LAN or local-only use

The desktop UI and kill switch already run on the local machine. Loopback stays available during Total Lockdown.

The phone companion page in this repository is the hosted page at `https://beaconfirewall.com/companion`. This repository does not ship a separate LAN relay server.

If you operate your own HTTPS relay that implements the same `/api/companion/*` routes, set `BEACON_COMPANION_URL` to that origin before starting `beacon-app`. Traffic then goes to that origin instead of `beaconfirewall.com`. The same fields listed above still leave the desktop process and reach that relay.

To keep companion traffic off the public internet and off any relay, do not pair.
