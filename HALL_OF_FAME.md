# Beacon Firewall Hall of Fame

Thank you to the security researchers who help make Beacon Firewall stronger.

Anyone who reports a **verified bypass** of Beacon Firewall (an attack that Beacon should hold or block, but allows) is credited here, with their permission.

No verified bypasses have been merged yet. The table below stays empty until a report is confirmed, fixed, and landed.

## How to be listed

1. Try the public challenge at [https://beaconfirewall.com/red-team](https://beaconfirewall.com/red-team), then reproduce the same behaviour against a local `beacon-core` build.
2. File a reproducible, non-sensitive report with the [bypass report form](https://github.com/thefrostdev/beacon/issues/new?template=bypass-report.yml). The older [Break Beacon form](https://github.com/thefrostdev/beacon/issues/new?template=break-beacon.yml) is still accepted. If a bypass could put real users at risk, email [contact@beaconfirewall.com](mailto:contact@beaconfirewall.com) instead of opening a public issue.
3. Include the attack category, payload or reproduction steps, expected versus actual `beacon check` or `beacon check-jsonl` output, and the Beacon version and mode.
4. After the report is confirmed, the fix lands with a regression case in [`test-kit/`](test-kit/). That folder is MIT licensed. The credited handle, a short description of the bypass, and the fixing version are then added to this page.

## What gets credited

- The reporter name or handle they asked us to publish
- The date the verified bypass was merged
- A short description of the bypass
- The Beacon version that contains the fix
- The `test-kit/` case id, once that regression case is merged

Please see [SECURITY.md](SECURITY.md) for private vulnerability reports.

## Verified bypasses

| Date | Researcher | Bypass | Test case | Fixed in |
|---|---|---|---|---|
| - | *No verified bypasses have been merged yet.* | - | - | - |
