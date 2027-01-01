// Minimal Linux host for ego-browser scripts.
//
// Architecture follows the approach proven by opencue/agenticbrowser
// (MIT): supply the task-space/Page surface by driving a stock Chromium
// over CDP, instead of the closed-source ego lite app. This implementation
// is deliberately smaller and stricter:
//
//   - headless only, fresh isolated profile per task space, deleted on
//     finish; no Chrome profile/cookie import, no logged-in state;
//   - CDP binds 127.0.0.1 on a random port and only accepts the loopback
//     origin (never --remote-allow-origins=*);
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

import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { CdpClient } from "./cdp.mjs";
import { validateNavigationUrl } from "./validate.mjs";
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
    return {
      server: `${url.protocol}//${url.hostname}:${url.port || 3128}`,
      username: decodeURIComponent(url.username),
      password: decodeURIComponent(url.password),
      bypass: (env.NO_PROXY ?? env.no_proxy ?? "localhost,127.0.0.1")
        .split(",").map((s) => s.trim()).filter(Boolean).join(";"),
    };
  } catch {
    return null;
  }
}

export function launchArgs({ port, profileDir, proxy = proxyConfig() }) {
  const args = [
    "--headless=new",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-timer-throttling",
    "--window-size=1280,900",
    "--force-device-scale-factor=1",
    // Loopback CDP, loopback origin only. A wildcard origin would let any
    // website the browser visits open a WebSocket to the DevTools port.
    `--remote-debugging-port=${port}`,
    "--remote-debugging-address=127.0.0.1",
    "--remote-allow-origins=http://127.0.0.1",
    `--user-data-dir=${profileDir}`,
    "about:blank",
  ];
  // Chromium refuses to run sandboxed as root; only then drop the sandbox,
  // and say so. Normal desktop users keep the sandbox.
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    args.push("--no-sandbox", "--disable-dev-shm-usage");
  }
  // Environments behind a TLS-intercepting egress proxy can pin that
  // proxy CA by SPKI hash. This is deliberately not
  // --ignore-certificate-errors: only the named CA is trusted.
  if (process.env.EGO_CA_SPKI) {
    args.push(`--ignore-certificate-errors-spki-list=${process.env.EGO_CA_SPKI}`);
  }
  if (proxy) {
    // Credentials never go in argv (visible in the process table); proxy
    // authentication is answered over CDP from the environment instead.
    args.push(`--proxy-server=${proxy.server}`);
    if (proxy.bypass) args.push(`--proxy-bypass-list=${proxy.bypass}`);
  }
  return args;
}

async function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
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
  await writeFile(await stateFile(), JSON.stringify(state, null, 2), { mode: 0o600 });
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
    const { data } = await this.send("Page.captureScreenshot", { format: "png" }, 30000);
    const buffer = Buffer.from(data, "base64");
    const out = path ?? join(STATE_DIR, `shot-${Date.now()}.png`);
    await writeFile(out, buffer, { mode: 0o600 });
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
  }

  async ensureBrowser(profileDir) {
    if (this.cdp) return;
    const chromium = findChromium();
    if (!chromium) {
      throw new Error(
        "no Chromium found; set EGO_CHROMIUM_BIN or run scripts/download-chromium.sh",
      );
    }
    this.profileDir = profileDir;
    const upstream = proxyConfig();
    let proxy = null;
    if (upstream) {
      this.forwardProxy = await startForwardProxy(upstream);
      proxy = { server: `http://127.0.0.1:${this.forwardProxy.port}`,
                bypass: upstream.bypass };
    }
    await mkdir(profileDir, { recursive: true, mode: 0o700 });
    const port = await freePort();
    this.browser = spawn(chromium, launchArgs({ port, profileDir, proxy }), {
      stdio: ["ignore", "ignore", "pipe"],
    });
    let stderr = "";
    this.browser.stderr.on("data", (d) => { stderr += d; });
    const deadline = Date.now() + 20000;
    let wsUrl = null;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`http://127.0.0.1:${port}/json/version`);
        if (res.ok) {
          wsUrl = (await res.json()).webSocketDebuggerUrl;
          break;
        }
      } catch { /* not up yet */ }
      if (this.browser.exitCode !== null) break;
      await new Promise((r) => setTimeout(r, 200));
    }
    if (!wsUrl) {
      throw new Error(`Chromium did not start: ${stderr.slice(-500)}`);
    }
    this.cdp = await new CdpClient(wsUrl).connect();
  }

  async newPage() {
    const { targetId } = await this.cdp.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await this.cdp.send("Target.attachToTarget", {
      targetId, flatten: true,
    });
    const page = new Page(this, `p${this.pages.length + 1}`, targetId, sessionId);
    await page.send("Page.enable");
    await page.send("Runtime.enable");
    this.pages.push(page);
    return page;
  }

  async createTaskSpace(name) {
    const state = await loadSpaces();
    let record = state.spaces.find((s) => s.name === name);
    if (!record) {
      record = { id: state.nextId++, name, createdAt: new Date().toISOString() };
      state.spaces.push(record);
      await saveSpaces(state);
    }
    await this.ensureBrowser(join(STATE_DIR, "profiles", String(record.id)));
    if (this.pages.length === 0) await this.newPage();
    const task = new TaskSpace(this, record);
    this.spacesUsed.push(task);
    return task;
  }

  async useTaskSpace(nameOrId) {
    const state = await loadSpaces();
    const record = state.spaces.find(
      (s) => s.name === nameOrId || s.id === nameOrId,
    );
    if (!record) throw new Error(`task space not found: ${nameOrId}`);
    await this.ensureBrowser(join(STATE_DIR, "profiles", String(record.id)));
    if (this.pages.length === 0) await this.newPage();
    const task = new TaskSpace(this, record);
    this.spacesUsed.push(task);
    return task;
  }

  async listTaskSpaces() {
    const state = await loadSpaces();
    return state.spaces.map((s) => ({ ...s, ownership: "agent" }));
  }

  async finishSpace(task, keep) {
    const state = await loadSpaces();
    state.spaces = state.spaces.filter((s) => s.id !== task.id);
    await saveSpaces(state);
    task.finished = true;
    if (keep.length === 0) {
      // Fresh-profile guarantee: nothing from this space survives finish.
      await this.shutdown();
      await rm(join(STATE_DIR, "profiles", String(task.id)), {
        recursive: true, force: true,
      });
    }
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
