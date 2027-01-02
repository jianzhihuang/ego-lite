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

Optional display/locale settings (normal browser configuration, no
fingerprint spoofing):

- `EGO_HEADED=1` runs a real window instead of `--headless=new`. It
  needs a display (`DISPLAY`, e.g. under `xvfb-run`) and a full Chrome
  build via `$EGO_CHROMIUM_BIN`; the pinned headless shell cannot do
  this. Headed mode adds `--disable-gpu` for virtual displays.
- `EGO_LANG=zh-TW` sets `--lang` and `--accept-lang`.
- Timezone follows the standard `TZ` environment variable.

## Security model

Differences from a full desktop port are intentional restrictions:

- **No logged-in state.** Each task space gets a fresh, isolated
  Chromium profile that `finish({ keep: [] })` deletes. There is no
  Chrome profile/cookie import and no third-party sign-in flow, so this
  host cannot act as the user's real accounts. Login, payment, and
  captcha work stays in the user's own browser.
- **No CDP TCP port.** DevTools runs over `--remote-debugging-pipe`
  (inherited FDs), so there is no loopback port for another local
  process to hijack and no Origin check to get wrong.
- **No servers.** No HTTP UI, no MCP server, no background daemon, no
  telemetry, no update check. The host makes no network requests of its
  own; only the browser navigates where the script tells it.
- **SSRF guard on every request.** Private/loopback addresses
  (including IPv4-mapped/IPv4-translated/NAT64/6to4 IPv6 forms),
  trailing-dot and single-label hostnames, non-standard ports,
  non-http(s) schemes, and URLs with embedded credentials are refused
  (`src/validate.mjs`). The check runs via both CDP Fetch interception
  across all auto-attached targets (pages, popups, OOPIFs, and workers)
  and the local loopback guard proxy (`--proxy-bypass-list=<-loopback>`,
  covering WebSockets too). When `EGO_DNS_CHECK=1` is set without an
  upstream proxy, DNS is resolved fail-closed and the verified IP is
  pinned on connect (preventing DNS rebinding). Set `EGO_ALLOW_PRIVATE=1`
  only for local development against your own services.
- **Sandbox stays on.** As root, where Chromium cannot sandbox, the
  host refuses to start unless the operator explicitly sets
  `EGO_ALLOW_NO_SANDBOX=1`, and warns on stderr when it does.
- **Whitelisted browser environment.** Chromium is spawned with a
  minimal env allowlist and profile-local `XDG_CONFIG_HOME` /
  `XDG_CACHE_HOME`, so proxy credentials and other host secrets are not
  inherited into the browser process tree.
- **Script trust boundary.** `ego-browser nodejs` executes the stdin
  script with full local Node.js privileges, like the upstream CLI.
  Treat script generation as code execution: if page content can
  influence the script (prompt injection), run the host in an isolated
  container/VM. Screenshot paths are restricted (with `realpath` +
  `O_NOFOLLOW` symlink checks) to the working directory,
  `$EGO_LINUX_STATE_DIR/screenshots`, or `$EGO_SCREENSHOT_DIR`.
- **State is minimal and private.** `~/.local/share/ego-lite-linux/`
  (mode 0700) holds space names/ids and profiles; no page content is
  written to disk except screenshots the script explicitly requests.
- **Authenticated egress proxies** (cloud VMs) are supported without
  leaking credentials: the host runs a loopback forwarding proxy
  (`src/proxy.mjs`, supporting both `http://` and `https://` upstream
  proxies over TLS) that adds `Proxy-Authorization` from the
  `HTTPS_PROXY` environment variable in memory only. Credentials never
  appear in Chromium's argv, on disk, or in logs, and Chromium itself
  must present a random per-run credential to the local proxy
  (answered over CDP only for the local proxy origin, so other local
  processes cannot ride it). If that proxy also intercepts TLS, point
  `EGO_CA_CERT` at its CA certificate: it is imported into a
  profile-local NSS database so Chromium verifies normally.
  `EGO_CA_SPKI=<base64 SPKI hash>` remains as a fallback; certificate
  verification is never disabled wholesale.
  Note the pinned Chromium build needs regular version bumps — treat
  `scripts/download-chromium.sh` as a starting point, not a frozen
  binary to run for months.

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
