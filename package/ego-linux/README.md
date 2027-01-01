# ego-linux — minimal Linux host

The ego lite app ships for macOS and Windows only, so `ego-browser`
scripts cannot run on Linux. This package supplies a small host that
implements the task-space/Page surface those scripts use, by driving a
stock Chromium over CDP.

The approach follows the one proven by
[opencue/agenticbrowser](https://github.com/opencue/agenticbrowser)
(MIT), an unofficial Linux port of ego lite. This is an independent,
deliberately smaller implementation written for a narrower job: public
page reading, dynamic pages, batch collection, and screenshots as a
fallback engine. It is not a replacement for the ego lite app.

## Install

```sh
sh package/ego-linux/scripts/install.sh          # links ~/.local/bin/ego-browser
sh package/ego-linux/scripts/download-chromium.sh # optional pinned headless shell
ego-browser --version
```

Chromium discovery order: `$EGO_CHROMIUM_BIN`, the pinned headless shell
under `~/.cache/ego-linux/`, then `chromium` / `google-chrome` /
`brave-browser` in `/usr/bin`. The download script fetches one pinned
Chrome for Testing build from Google's CDN and verifies its SHA-256
before extracting; it trusts no other source.

## Use

```sh
ego-browser nodejs <<'EOF'
const task = await createTaskSpace("inspect example page");
const page = task.page("p1");
await page.goto("https://example.com");
console.log(await page.snapshot());
EOF

ego-browser nodejs <<'EOF'
const task = await useTaskSpace("inspect example page");
await task.finish({ keep: [] });
EOF
```

`ego-browser skill` prints the supported API.

## Security model

Differences from a full desktop port are intentional restrictions:

- **No logged-in state.** Each task space gets a fresh, isolated
  Chromium profile that `finish({ keep: [] })` deletes. There is no
  Chrome profile/cookie import and no third-party sign-in flow, so this
  host cannot act as the user's real accounts. Login, payment, and
  captcha work stays in the user's own browser.
- **Loopback-only CDP.** The DevTools port binds `127.0.0.1` on a random
  port and accepts only the `http://127.0.0.1` origin — never
  `--remote-allow-origins=*`, which would let any visited website open a
  WebSocket to the DevTools endpoint.
- **No servers.** No HTTP UI, no MCP server, no background daemon, no
  telemetry, no update check. The host makes no network requests of its
  own; only the browser navigates where the script tells it.
- **SSRF guard.** Navigation to private/loopback addresses,
  non-standard ports, non-http(s) schemes, and URLs with embedded
  credentials is refused (`src/validate.mjs`). Set
  `EGO_ALLOW_PRIVATE=1` only for local development against your own
  services.
- **Sandbox stays on** for normal users; `--no-sandbox` is added only
  when running as root, where Chromium cannot sandbox.
- **State is minimal and private.** `~/.local/share/ego-lite-linux/`
  (mode 0700) holds space names/ids and profiles; no page content is
  written to disk except screenshots the script explicitly requests.
- **Authenticated egress proxies** (cloud VMs) are supported without
  leaking credentials: the host runs a loopback forwarding proxy
  (`src/proxy.mjs`) that adds `Proxy-Authorization` from the
  `HTTPS_PROXY` environment variable in memory only. Credentials never
  appear in Chromium's argv, on disk, or in logs. If that proxy also
  intercepts TLS, pin its CA with `EGO_CA_SPKI=<base64 SPKI hash>`; only
  that CA is trusted, certificate verification is never disabled
  wholesale.

## Limitations

- Headless only; no window, no `handOff` to a human.
- Pages do not persist across `nodejs` rounds. Each round launches its
  own browser; the profile directory persists until `finish`.
- Snapshot output is a compact accessibility-tree rendering with `@N`
  refs, not the native ego lite format; refs are informational only.
- A datacenter IP and a fresh profile will still trip bot checks on
  sites like Reddit or Shopee search. That is a property of where the
  browser runs, not something this host tries to disguise: there is no
  stealth or fingerprint spoofing.
