// Minimal Linux host for ego-browser scripts.
//
// Architecture follows the approach proven by opencue/agenticbrowser
// (MIT): supply the task-space/Page surface by driving a stock Chromium
// over CDP, instead of the closed-source ego lite app. This implementation
// is deliberately smaller and stricter:
//
//   - headless only, fresh isolated profile per task space, deleted on
//     finish; no Chrome profile/cookie import, no logged-in state;
//   - CDP runs over --remote-debugging-pipe (inherited FDs): no TCP
//     listener for another local process to hijack, no Origin to forge;
//   - no HTTP UI server, no MCP server, no third-party sign-in flow,
//     no telemetry, no update check, no external requests of its own;
//   - navigation URLs are validated (see validate.mjs): private/loopback
//     targets and embedded credentials are refused by default;
//   - state directory is created 0700 and holds no page content.
//
// Limitations vs the ego lite app: pages do not persist across `nodejs`
// rounds (each round launches its own browser; the profile directory is
// what persists), there is no GUI, handOff/takeOver are no-ops, and the
// snapshot format is a compact accessibility-tree rendering, not the
// native one. Login/payment/captcha work does not belong here.

import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { lookup } from "node:dns/promises";
import { randomBytes } from "node:crypto";
import {
  lstat, mkdir, open, readFile, realpath, rename, rm, stat, unlink, writeFile,
} from "node:fs/promises";
import { constants as fsConstants, existsSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { CdpClient } from "./cdp.mjs";
import { isPrivateIp, validateNavigationUrl } from "./validate.mjs";
import { startForwardProxy } from "./proxy.mjs";

export const VERSION = "0.1.0-linux-minimal";

const STATE_DIR = process.env.EGO_LINUX_STATE_DIR
  ?? join(homedir(), ".local", "share", "ego-lite-linux");
const ALLOW_PRIVATE = process.env.EGO_ALLOW_PRIVATE === "1";

export function findChromium() {
  const candidates = [
    process.env.EGO_CHROMIUM_BIN,
    join(homedir(), ".cache", "ego-linux", "chrome-headless-shell-linux64", "chrome-headless-shell"),
    "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
    "/usr/bin/brave-browser",
  ].filter(Boolean);
  return candidates.find((p) => existsSync(p)) ?? null;
}

export function proxyConfig(env = process.env) {
  const raw = env.HTTPS_PROXY ?? env.https_proxy ?? env.HTTP_PROXY ?? env.http_proxy;
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    const defaultPort = url.protocol === "https:" ? "443" : "3128";
    return {
      server: `${url.protocol}//${url.hostname}:${url.port || defaultPort}`,
      username: decodeURIComponent(url.username),
      password: decodeURIComponent(url.password),
      bypass: (env.NO_PROXY ?? env.no_proxy ?? "localhost,127.0.0.1")
        .split(",").map((s) => s.trim()).filter(Boolean).join(";"),
    };
  } catch {
    return null;
  }
}

export function isExpectedProxyChallenge(authChallenge, forwardProxy) {
  if (!forwardProxy || authChallenge?.source !== "Proxy") return false;
  const origin = String(authChallenge.origin ?? "").replace(/\/+$/, "").toLowerCase();
  return origin === `http://127.0.0.1:${forwardProxy.port}`;
}

export async function checkPublicDns(host, resolveDns = lookup) {
  const bare = host.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  let records;
  try {
    records = await resolveDns(bare, { all: true });
  } catch {
    return false; // fail-closed on DNS errors
  }
  return Array.isArray(records) && records.length > 0 &&
    records.every((r) => !isPrivateIp(r.address));
}

export async function resolveScreenshotPath(
  rawPath,
  {
    cwd = process.cwd(),
    stateDir = STATE_DIR,
    screenshotDir = process.env.EGO_SCREENSHOT_DIR,
  } = {},
) {
  const defaultDir = join(stateDir, "screenshots");
  if (!rawPath) {
    await mkdir(defaultDir, { recursive: true, mode: 0o700 });
  }
  const candidate = rawPath
    ? resolve(cwd, rawPath)
    : join(defaultDir, `shot-${Date.now()}-${randomBytes(4).toString("hex")}.png`);
  // Only allow the working directory, STATE_DIR/screenshots (not STATE_DIR
  // itself, so spaces.json and profiles/ cannot be overwritten), or
  // EGO_SCREENSHOT_DIR.
  const candidateRoots = [cwd, defaultDir, ...(screenshotDir ? [screenshotDir] : [])];
  const realRoots = [];
  for (const root of candidateRoots) {
    try {
      realRoots.push(await realpath(resolve(root)));
    } catch { /* root does not exist yet */ }
  }
  let parentReal;
  try {
    parentReal = await realpath(dirname(candidate));
  } catch {
    throw new Error(`screenshot parent directory does not exist: ${dirname(candidate)}`);
  }
  const allowed = realRoots.some(
    (root) => parentReal === root || parentReal.startsWith(root + sep),
  );
  if (!allowed) {
    throw new Error(
      `screenshot path must be under the working directory, screenshots dir, or EGO_SCREENSHOT_DIR: ${candidate}`,
    );
  }
  const out = join(parentReal, basename(candidate));
  try {
    const st = await lstat(out);
    if (st.isSymbolicLink() || st.isDirectory()) {
      throw new Error(`refusing to overwrite symlink or directory: ${out}`);
    }
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }
  return out;
}

export function launchArgs({ profileDir, proxy = null }) {
  const args = [
    // EGO_HEADED=1 runs a real window (needs DISPLAY, e.g. Xvfb):
    // normal browser configuration, no fingerprint spoofing.
    ...(process.env.EGO_HEADED === "1" ? ["--disable-gpu"] : ["--headless=new"]),
    ...(process.env.EGO_LANG
      ? [`--lang=${process.env.EGO_LANG}`, `--accept-lang=${process.env.EGO_LANG},zh,en`]
      : []),
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-timer-throttling",
    "--window-size=1280,900",
    "--force-device-scale-factor=1",
    // CDP over inherited pipes: no debugging TCP port exists.
    "--remote-debugging-pipe",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-extensions",
    "--no-pings",
    `--user-data-dir=${profileDir}`,
    "about:blank",
  ];
  // Chromium cannot sandbox as root. Refuse to silently drop that
  // boundary: the operator must opt in explicitly, and it is announced.
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    if (process.env.EGO_ALLOW_NO_SANDBOX !== "1") {
      throw new Error(
        "refusing to run Chromium as root without a sandbox; " +
        "run as a normal user, or set EGO_ALLOW_NO_SANDBOX=1 to accept the risk",
      );
    }
    console.error("ego-browser: WARNING running Chromium with --no-sandbox as root");
    args.push("--no-sandbox", "--disable-dev-shm-usage");
  }
  // Environments behind a TLS-intercepting egress proxy can pin that
  // proxy CA by SPKI hash. This is deliberately not
  // --ignore-certificate-errors: only the named CA is trusted.
  if (process.env.EGO_CA_SPKI) {
    const spki = process.env.EGO_CA_SPKI;
    if (!/^[A-Za-z0-9+/]{43}=$/.test(spki)) {
      throw new Error("EGO_CA_SPKI must be a base64 SHA-256 SPKI hash");
    }
    args.push(`--ignore-certificate-errors-spki-list=${spki}`);
  }
  if (proxy) {
    // Credentials never go in argv (visible in the process table); proxy
    // authentication uses a per-run random credential answered over CDP.
    args.push(`--proxy-server=${proxy.server}`);
    if (proxy.bypass) args.push(`--proxy-bypass-list=${proxy.bypass}`);
  }
  return args;
}

async function stateFile() {
  await mkdir(STATE_DIR, { recursive: true, mode: 0o700 });
  return join(STATE_DIR, "spaces.json");
}

async function loadSpaces() {
  try {
    return JSON.parse(await readFile(await stateFile(), "utf8"));
  } catch {
    return { nextId: 1, spaces: [] };
  }
}

async function saveSpaces(state) {
  const file = await stateFile();
  const tmp = `${file}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  await writeFile(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  await rename(tmp, file);
}

// Serialize spaces.json read-modify-write across concurrent processes
// with an exclusive lock file; stale locks (>10s) are reaped under a
// secondary reap lock so two waiters cannot delete a newly acquired lock.
async function withSpacesLock(fn) {
  await mkdir(STATE_DIR, { recursive: true, mode: 0o700 });
  const lockPath = join(STATE_DIR, "spaces.lock");
  const reapPath = join(STATE_DIR, "spaces.lock.reap");
  const deadline = Date.now() + 10000;
  let handle = null;
  let myIno = null;
  while (!handle) {
    try {
      handle = await open(lockPath, "wx", 0o600);
      await handle.writeFile(`${process.pid}\n`);
      myIno = (await handle.stat()).ino;
    } catch {
      try {
        const info = await stat(lockPath);
        if (Date.now() - info.mtimeMs > 10000) {
          let reapHandle = null;
          try {
            reapHandle = await open(reapPath, "wx", 0o600);
            const current = await stat(lockPath).catch(() => null);
            if (current && Date.now() - current.mtimeMs > 10000) {
              await unlink(lockPath).catch(() => {});
            }
          } catch {
            const reapInfo = await stat(reapPath).catch(() => null);
            if (reapInfo && Date.now() - reapInfo.mtimeMs > 10000) {
              await unlink(reapPath).catch(() => {});
            }
          } finally {
            if (reapHandle) {
              await reapHandle.close().catch(() => {});
              await unlink(reapPath).catch(() => {});
            }
          }
        }
      } catch { /* raced removal */ }
      if (Date.now() > deadline) throw new Error("spaces.json lock timeout");
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  try {
    return await fn();
  } finally {
    await handle.close().catch(() => {});
    const current = await stat(lockPath).catch(() => null);
    if (current && current.ino === myIno) {
      await unlink(lockPath).catch(() => {});
    }
  }
}

class Page {
  constructor(host, label, targetId, sessionId) {
    this.host = host;
    this.label = label;
    this.targetId = targetId;
    this.sessionId = sessionId;
    this.openedBy = "agent";
  }

  async send(method, params = {}, timeoutMs) {
    return this.host.cdp.send(method, params, this.sessionId, timeoutMs);
  }

  async goto(rawUrl, { timeoutMs = 45000 } = {}) {
    const url = validateNavigationUrl(rawUrl, { allowPrivate: ALLOW_PRIVATE });
    await this.send("Page.enable");
    const loaded = this.host.cdp.waitFor("Page.loadEventFired", {
      sessionId: this.sessionId, timeoutMs,
    }).catch(() => null);
    const result = await this.send("Page.navigate", { url });
    if (result.errorText && result.errorText !== "net::ERR_ABORTED") {
      throw new Error(`navigation failed: ${result.errorText}`);
    }
    await loaded;
    return { url: await this.url(), title: await this.title() };
  }

  async evaluate(expression) {
    const source = typeof expression === "function"
      ? `(${expression.toString()})()`
      : String(expression);
    const result = await this.send("Runtime.evaluate", {
      expression: source, returnByValue: true, awaitPromise: true,
    });
    if (result.exceptionDetails) {
      const text = result.exceptionDetails.exception?.description
        ?? result.exceptionDetails.text ?? "evaluate failed";
      throw new Error(text);
    }
    return result.result?.value;
  }

  async url() {
    return this.evaluate("location.href");
  }

  async title() {
    return this.evaluate("document.title");
  }

  async waitForSelector(selector, { timeoutMs = 30000, state = "visible" } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const found = await this.evaluate(
        `Boolean(document.querySelector(${JSON.stringify(selector)}))`,
      ).catch(() => false);
      if (state === "hidden" ? !found : found) return true;
      await new Promise((r) => setTimeout(r, 200));
    }
    throw new Error(`waitForSelector timeout: ${selector}`);
  }

  async waitForFunction(fn, arg, { timeoutMs = 30000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    const source = typeof fn === "function" ? fn.toString() : String(fn);
    while (Date.now() < deadline) {
      const ok = await this.evaluate(
        `Boolean((${source})(${JSON.stringify(arg ?? null)}))`,
      ).catch(() => false);
      if (ok) return true;
      await new Promise((r) => setTimeout(r, 200));
    }
    throw new Error("waitForFunction timeout");
  }

  async snapshot({ scope = "full_page" } = {}) {
    await this.send("Accessibility.enable");
    const { nodes } = await this.send("Accessibility.getFullAXTree", {}, 30000);
    const lines = [`URL: ${await this.url()}`, `Title: ${await this.title()}`];
    let ref = 0;
    for (const node of nodes) {
      if (node.ignored) continue;
      const role = node.role?.value;
      if (!role || ["none", "generic", "InlineTextBox"].includes(role)) continue;
      const name = node.name?.value?.trim();
      if (!name && !["link", "button", "textbox", "heading", "img"].includes(role)) continue;
      ref += 1;
      lines.push(`ref=@${ref} ${role}${name ? ` "${name.slice(0, 200)}"` : ""}`);
      if (scope !== "full_page" && ref >= 200) break;
    }
    if (lines.length <= 2) {
      const text = await this.evaluate(
        "document.body ? document.body.innerText.slice(0, 20000) : ''",
      ).catch(() => "");
      if (text) lines.push(text);
    }
    return lines.join("\n");
  }

  async screenshot({ path } = {}) {
    const out = await resolveScreenshotPath(path);
    const { data } = await this.send("Page.captureScreenshot", { format: "png" }, 30000);
    const buffer = Buffer.from(data, "base64");
    const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC |
      (fsConstants.O_NOFOLLOW ?? 0);
    const handle = await open(out, flags, 0o600);
    try {
      await handle.writeFile(buffer);
    } finally {
      await handle.close();
    }
    return out;
  }

  async click(selector) {
    const ok = await this.evaluate(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.scrollIntoView({ block: "center" });
      el.click();
      return true;
    })()`);
    if (!ok) throw new Error(`click: no element matches ${selector}`);
  }

  async fill(selector, value) {
    const ok = await this.evaluate(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.focus();
      const setter = Object.getOwnPropertyDescriptor(
        Object.getPrototypeOf(el), "value")?.set;
      if (setter) setter.call(el, ${JSON.stringify(String(value))});
      else el.value = ${JSON.stringify(String(value))};
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    })()`);
    if (!ok) throw new Error(`fill: no element matches ${selector}`);
  }

  async close() {
    await this.host.cdp.send("Target.closeTarget", { targetId: this.targetId })
      .catch(() => {});
    this.host.pages = this.host.pages.filter((p) => p !== this);
  }
}

class TaskSpace {
  constructor(host, record) {
    this.host = host;
    this.id = record.id;
    this.name = record.name;
    this.ownership = "agent";
  }

  page(label = "p1") {
    const existing = this.host.pages.find((p) => p.label === label);
    if (!existing) throw new Error(`no page labeled ${label}; call newPage() first`);
    return existing;
  }

  async newPage() {
    return this.host.newPage();
  }

  async pages() {
    return [...this.host.pages];
  }

  async tabs() {
    const tabs = [];
    for (const page of this.host.pages) {
      tabs.push({
        label: page.label, page,
        title: await page.title().catch(() => ""),
        url: await page.url().catch(() => ""),
        openedBy: page.openedBy,
      });
    }
    return tabs;
  }

  async handOff() {
    // Headless host: there is no window to hand to the user.
    return { done: false, skipped: "headless-linux-host" };
  }

  async finish({ keep = [] } = {}) {
    await this.host.finishSpace(this, keep);
    return { done: true };
  }
}

export class LinuxHost {
  constructor() {
    this.pages = [];
    this.spacesUsed = [];
    this.browser = null;
    this.cdp = null;
    this.profileDir = null;
    this.targetSessions = new Map();
    this.fetchEnabledSessions = new Set();
    this.sessionReady = new Map();
  }

  async ensureBrowser(profileDir) {
    if (this.cdp) {
      if (this.profileDir !== profileDir) {
        throw new Error(
          "one script round drives one task space/profile; " +
          "finish this space before creating another",
        );
      }
      return;
    }
    const chromium = findChromium();
    if (!chromium) {
      throw new Error(
        "no Chromium found; set EGO_CHROMIUM_BIN or run scripts/download-chromium.sh",
      );
    }
    this.profileDir = profileDir;
    const upstream = proxyConfig();
    const dnsCheck = process.env.EGO_DNS_CHECK === "1";
    let proxy = null;
    if (upstream || !ALLOW_PRIVATE) {
      this.forwardProxy = await startForwardProxy(upstream, {
        allowPrivate: ALLOW_PRIVATE,
        dnsCheck,
      });
      proxy = {
        server: `http://127.0.0.1:${this.forwardProxy.port}`,
        // When blocking private targets, force loopback traffic (including
        // WebSockets) through the local guard proxy instead of bypassing it.
        bypass: ALLOW_PRIVATE ? (upstream?.bypass ?? "") : "<-loopback>",
      };
    }
    const xdgConfig = join(profileDir, "xdg-config");
    const xdgCache = join(profileDir, "xdg-cache");
    await mkdir(xdgConfig, { recursive: true, mode: 0o700 });
    await mkdir(xdgCache, { recursive: true, mode: 0o700 });
    // Whitelisted environment: the browser must not inherit proxy
    // credentials, user XDG directories, or any other secrets from the host.
    const env = {
      XDG_CONFIG_HOME: xdgConfig,
      XDG_CACHE_HOME: xdgCache,
    };
    for (const key of ["PATH", "HOME", "LANG", "LC_ALL", "TZ",
      "XDG_RUNTIME_DIR", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"]) {
      if (process.env[key]) env[key] = process.env[key];
    }
    if (process.env.EGO_CA_CERT) {
      // TLS-intercepting egress proxy: import its CA into a profile-local
      // NSS database so Chromium verifies normally. (The SPKI
      // ignore-list alternative interacts badly with Fetch interception.)
      const nssHome = join(profileDir, "nss-home");
      const nssDb = join(nssHome, ".pki", "nssdb");
      await mkdir(nssDb, { recursive: true, mode: 0o700 });
      const run = promisify(execFile);
      await run("certutil", ["-d", `sql:${nssDb}`, "-N", "--empty-password"])
        .catch(() => {});
      await run("certutil", ["-d", `sql:${nssDb}`, "-A", "-t", "C,,",
        "-n", "ego-egress-ca", "-i", process.env.EGO_CA_CERT]);
      env.HOME = nssHome;
    }
    this.browser = spawn(chromium, launchArgs({ profileDir, proxy }), {
      stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"],
      env,
    });
    let stderr = "";
    this.browser.stderr.on("data", (d) => { stderr += d; });
    this.browser.once("exit", (code) => {
      if (!this.cdpReady) this.browserExit = { code, stderr: stderr.slice(-500) };
    });
    this.cdp = new CdpClient(this.browser.stdio[3], this.browser.stdio[4]);
    try {
      await this.cdp.send("Browser.getVersion", {}, undefined, 20000);
    } catch (error) {
      throw new Error(
        `Chromium did not start: ${this.browserExit?.stderr ?? error.message}`,
      );
    }
    this.cdpReady = true;
    await this.cdp.send("Browser.setDownloadBehavior", { behavior: "deny" })
      .catch(() => {});
    this.installRequestGuard();
    await this.cdp.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    }).catch(() => {});
  }

  // Validate every network request across all targets (pages, popups,
  // OOPIFs, and workers), not just the first navigation: redirects,
  // subresources, fetch/XHR, and clicks to private targets are refused here.
  // Also answers the local loopback proxy's per-run credential challenge.
  installRequestGuard() {
    this.cdp.on("Target.attachedToTarget", (params) => {
      const childSessionId = params.sessionId;
      const targetId = params.targetInfo?.targetId;
      if (!childSessionId) return;
      if (targetId && !this.targetSessions.has(targetId)) {
        this.targetSessions.set(targetId, childSessionId);
      }
      this.fetchEnabledSessions.add(childSessionId);
      const ready = (async () => {
        try {
          await this.cdp.send("Fetch.enable", {
            handleAuthRequests: true,
            patterns: [{ urlPattern: "*" }],
          }, childSessionId).catch(() => {});
          await this.cdp.send("Target.setAutoAttach", {
            autoAttach: true,
            waitForDebuggerOnStart: true,
            flatten: true,
          }, childSessionId).catch(() => {});
        } finally {
          if (params.waitingForDebugger) {
            await this.cdp.send("Runtime.runIfWaitingForDebugger", {}, childSessionId)
              .catch(() => {});
          }
        }
      })();
      this.sessionReady.set(childSessionId, ready);
    });

    this.cdp.on("Target.detachedFromTarget", (params) => {
      if (params.sessionId) {
        this.fetchEnabledSessions.delete(params.sessionId);
        this.sessionReady.delete(params.sessionId);
      }
      if (params.targetId && this.targetSessions.get(params.targetId) === params.sessionId) {
        this.targetSessions.delete(params.targetId);
      }
    });

    this.cdp.on("Fetch.requestPaused", async (params, sessionId) => {
      const url = params.request?.url ?? "";
      let allowed = true;
      try {
        validateNavigationUrl(url, { allowPrivate: ALLOW_PRIVATE });
        if (process.env.EGO_DNS_CHECK === "1" && !ALLOW_PRIVATE) {
          const parsed = new URL(url);
          if (parsed.protocol === "http:" || parsed.protocol === "https:") {
            allowed = await checkPublicDns(parsed.hostname);
          }
        }
      } catch {
        allowed = false;
      }
      if (allowed) {
        await this.cdp.send("Fetch.continueRequest",
          { requestId: params.requestId }, sessionId).catch(() => {});
      } else {
        await this.cdp.send("Fetch.failRequest",
          { requestId: params.requestId, errorReason: "BlockedByClient" },
          sessionId).catch(() => {});
      }
    });

    this.cdp.on("Fetch.authRequired", async (params, sessionId) => {
      const isLocalProxy = isExpectedProxyChallenge(
        params.authChallenge,
        this.forwardProxy,
      );
      await this.cdp.send("Fetch.continueWithAuth", {
        requestId: params.requestId,
        authChallengeResponse: isLocalProxy
          ? { response: "ProvideCredentials",
              username: this.forwardProxy.localUser,
              password: this.forwardProxy.localPass }
          : { response: "CancelAuth" },
      }, sessionId).catch(() => {});
    });
  }

  async newPage() {
    const { targetId } = await this.cdp.send("Target.createTarget", { url: "about:blank" });
    let sessionId = this.targetSessions.get(targetId);
    if (!sessionId) {
      ({ sessionId } = await this.cdp.send("Target.attachToTarget", {
        targetId, flatten: true,
      }));
      this.targetSessions.set(targetId, sessionId);
    }
    const ready = this.sessionReady.get(sessionId);
    if (ready) await ready;
    const page = new Page(this, `p${this.pages.length + 1}`, targetId, sessionId);
    await page.send("Page.enable");
    await page.send("Runtime.enable");
    if (!this.fetchEnabledSessions.has(sessionId)) {
      this.fetchEnabledSessions.add(sessionId);
      await page.send("Fetch.enable", {
        handleAuthRequests: true,
        patterns: [{ urlPattern: "*" }],
      });
      await page.send("Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
      }).catch(() => {});
    }
    this.pages.push(page);
    return page;
  }

  profileDirFor(record) {
    if (!Number.isInteger(record.id) || record.id <= 0) {
      throw new Error(`invalid task space id in state: ${record.id}`);
    }
    return join(STATE_DIR, "profiles", String(record.id));
  }

  async createTaskSpace(name) {
    const record = await withSpacesLock(async () => {
      const state = await loadSpaces();
      if (state.spaces.some((space) => space.name === name)) {
        throw new Error(
          `task space already exists: ${name}; useTaskSpace() to continue it, ` +
          "or finish it first (profiles are never silently reused)",
        );
      }
      const created = { id: state.nextId++, name, createdAt: new Date().toISOString() };
      state.spaces.push(created);
      await saveSpaces(state);
      return created;
    });
    await this.ensureBrowser(this.profileDirFor(record));
    if (this.pages.length === 0) await this.newPage();
    const task = new TaskSpace(this, record);
    this.spacesUsed.push(task);
    return task;
  }

  async useTaskSpace(nameOrId) {
    const record = await withSpacesLock(async () => {
      const state = await loadSpaces();
      return state.spaces.find(
        (space) => space.name === nameOrId || space.id === nameOrId,
      );
    });
    if (!record) throw new Error(`task space not found: ${nameOrId}`);
    await this.ensureBrowser(this.profileDirFor(record));
    if (this.pages.length === 0) await this.newPage();
    const task = new TaskSpace(this, record);
    this.spacesUsed.push(task);
    return task;
  }

  async listTaskSpaces() {
    const state = await loadSpaces();
    return state.spaces.map((space) => ({ ...space, ownership: "agent" }));
  }

  async finishSpace(task, keep) {
    if (keep.length > 0) {
      // Kept pages mean the space (record + profile) stays addressable
      // for a later round; nothing is orphaned on disk.
      task.finished = false;
      return;
    }
    await withSpacesLock(async () => {
      const state = await loadSpaces();
      state.spaces = state.spaces.filter((space) => space.id !== task.id);
      await saveSpaces(state);
    });
    task.finished = true;
    // Fresh-profile guarantee: nothing from this space survives finish.
    await this.shutdown();
    await rm(this.profileDirFor(task), { recursive: true, force: true });
  }

  async shutdown() {
    if (this.cdp) {
      await this.cdp.send("Browser.close", {}, undefined, 5000).catch(() => {});
      this.cdp.close();
      this.cdp = null;
    }
    if (this.browser && this.browser.exitCode === null) {
      this.browser.kill("SIGTERM");
      await Promise.race([
        new Promise((r) => this.browser.once("exit", r)),
        new Promise((r) => setTimeout(r, 3000)),
      ]);
      if (this.browser.exitCode === null) this.browser.kill("SIGKILL");
    }
    this.browser = null;
    this.pages = [];
    this.targetSessions.clear();
    this.fetchEnabledSessions.clear();
    this.sessionReady.clear();
    if (this.forwardProxy) {
      await this.forwardProxy.close().catch(() => {});
      this.forwardProxy = null;
    }
  }

  statusLine() {
    if (this.spacesUsed.length === 0) return null;
    const parts = this.spacesUsed.map((task) => {
      const state = task.finished ? "finished" : "ready";
      const pages = this.pages.map((p) => p.label).join(", ");
      return `${task.id} ${JSON.stringify(task.name)} ${state}${pages ? `: ${pages}` : ""}`;
    });
    return `[${parts.join("; ")}]`;
  }
}
