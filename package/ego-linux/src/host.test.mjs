import assert from "node:assert/strict";
import test from "node:test";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { createServer as createNetServer, connect as netConnect } from "node:net";
import { PassThrough } from "node:stream";
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateConnectTarget, validateNavigationUrl } from "./validate.mjs";
import {
  checkPublicDns,
  isExpectedProxyChallenge,
  launchArgs,
  proxyConfig,
  resolveScreenshotPath,
} from "./host.mjs";
import { startForwardProxy } from "./proxy.mjs";
import { CdpClient } from "./cdp.mjs";

test("public https URL passes", () => {
  assert.equal(validateNavigationUrl("https://example.com/a?b=1"),
    "https://example.com/a?b=1");
});

test("private and loopback targets are blocked by default", () => {
  for (const url of [
    "http://127.0.0.1/admin",
    "http://10.0.0.5/",
    "http://192.168.1.1/",
    "http://172.16.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/",
    "http://localhost:8080/",
    "http://printer.local/",
    "http://service.internal/",
  ]) {
    assert.throws(() => validateNavigationUrl(url), /blocked/, url);
  }
});

test("embedded credentials and non-http schemes are blocked", () => {
  assert.throws(() => validateNavigationUrl("https://user:pass@example.com/"),
    /credentials/);
  assert.throws(() => validateNavigationUrl("file:///etc/passwd"), /scheme/);
  assert.throws(() => validateNavigationUrl("javascript:alert(1)"), /scheme/);
});

test("non-standard ports are blocked unless explicitly allowed", () => {
  assert.throws(() => validateNavigationUrl("https://example.com:8443/"), /port/);
  assert.equal(
    validateNavigationUrl("http://127.0.0.1:3000/", { allowPrivate: true }),
    "http://127.0.0.1:3000/",
  );
});

test("launch args use CDP pipe, no debugging TCP port or wildcard origin", () => {
  const prev = process.env.EGO_ALLOW_NO_SANDBOX;
  process.env.EGO_ALLOW_NO_SANDBOX = "1";
  try {
    const args = launchArgs({ profileDir: "/tmp/profile" });
    assert.ok(args.includes("--remote-debugging-pipe"));
    assert.ok(!args.some((a) => a.startsWith("--remote-debugging-port")));
    assert.ok(!args.some((a) => a.includes("allow-origins")));
    assert.ok(!args.includes("--disable-web-security"));
    assert.ok(!args.includes("--ignore-certificate-errors"));
  } finally {
    if (prev === undefined) delete process.env.EGO_ALLOW_NO_SANDBOX;
    else process.env.EGO_ALLOW_NO_SANDBOX = prev;
  }
});

test("headed and language settings are opt-in launch flags", () => {
  const prev = { ...process.env };
  process.env.EGO_ALLOW_NO_SANDBOX = "1";
  try {
    delete process.env.EGO_HEADED;
    delete process.env.EGO_LANG;
    let args = launchArgs({ profileDir: "/tmp/profile" });
    assert.ok(args.includes("--headless=new"));
    assert.ok(!args.some((a) => a.startsWith("--lang=")));
    process.env.EGO_HEADED = "1";
    process.env.EGO_LANG = "zh-TW";
    args = launchArgs({ profileDir: "/tmp/profile" });
    assert.ok(!args.includes("--headless=new"));
    assert.ok(args.includes("--disable-gpu"));
    assert.ok(args.includes("--lang=zh-TW"));
    assert.ok(args.some((a) => a.startsWith("--accept-lang=zh-TW")));
  } finally {
    process.env = prev;
  }
});

test("mapped/translated/6to4 IPv6, trailing dots, single labels, multicast are blocked", () => {
  for (const url of [
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:10.0.0.1]/",
    "http://[::ffff:0:127.0.0.1]/",
    "http://[64:ff9b::127.0.0.1]/",
    "http://[2002:7f00:1::]/",
    "http://[2002:a9fe:a9fe::]/",
    "http://[100::1]/",
    "http://[fec0::1]/",
    "http://[ff02::1]/",
    "http://224.0.0.1/",
    "http://localhost./",
    "http://metadata.google.internal./",
    "http://printer.local./",
    "http://metadata/",
    "http://redis/",
  ]) {
    assert.throws(() => validateNavigationUrl(url), /blocked/, url);
  }
  assert.equal(validateNavigationUrl("https://example.com./"),
    "https://example.com./");
  assert.equal(
    validateNavigationUrl("https://[2606:2800:220:1:248:1893:25c8:1946]/"),
    "https://[2606:2800:220:1:248:1893:25c8:1946]/",
  );
});

test("CONNECT targets reject SSRF targets and URL delimiter injections", () => {
  assert.deepEqual(validateConnectTarget("example.com:443"),
    { host: "example.com", port: 443 });
  for (const target of [
    "127.0.0.1:443",
    "example.com:22",
    "localhost.:443",
    "metadata:443",
    "example.com",
    "a b:443",
    "example.com#127.0.0.1:22",
    "example.com?foo:8080",
    "example.com/foo:22",
    "example.com\\@127.0.0.1:22",
    "example.com:00443",
    "example.com:0",
    "example.com:65536",
    "[::ffff:0:127.0.0.1]:443",
    "[2002:7f00:1::]:443",
  ]) {
    assert.throws(() => validateConnectTarget(target), undefined, target);
  }
});

test("checkPublicDns fails closed on empty results, errors, or private records", async () => {
  assert.equal(await checkPublicDns("example.com", async () => []), false);
  assert.equal(await checkPublicDns("example.com", async () => {
    throw new Error("ENOTFOUND");
  }), false);
  assert.equal(await checkPublicDns("example.com", async () => [
    { address: "93.184.216.34", family: 4 },
    { address: "127.0.0.1", family: 4 },
  ]), false);
  assert.equal(await checkPublicDns("example.com", async () => [
    { address: "93.184.216.34", family: 4 },
  ]), true);
});

test("isExpectedProxyChallenge only matches the local loopback proxy origin", () => {
  const proxy = { port: 41234 };
  assert.equal(isExpectedProxyChallenge({
    source: "Proxy", origin: "http://127.0.0.1:41234",
  }, proxy), true);
  assert.equal(isExpectedProxyChallenge({
    source: "Proxy", origin: "http://127.0.0.1:41234/",
  }, proxy), true);
  assert.equal(isExpectedProxyChallenge({
    source: "Server", origin: "http://127.0.0.1:41234",
  }, proxy), false);
  assert.equal(isExpectedProxyChallenge({
    source: "Proxy", origin: "http://127.0.0.1:9999",
  }, proxy), false);
  assert.equal(isExpectedProxyChallenge({
    source: "Proxy", origin: "https://evil.example:41234",
  }, proxy), false);
  assert.equal(isExpectedProxyChallenge({
    source: "Proxy", origin: "http://127.0.0.1:41234",
  }, null), false);
});

test("proxyConfig uses port 443 for https upstream and rejects unsupported schemes", () => {
  assert.equal(
    proxyConfig({ HTTPS_PROXY: "https://u:p@proxy.example.com" }).server,
    "https://proxy.example.com:443",
  );
  assert.equal(
    proxyConfig({ HTTP_PROXY: "http://proxy.example.com" }).server,
    "http://proxy.example.com:3128",
  );
  assert.equal(
    proxyConfig({ HTTPS_PROXY: "socks5://proxy.example.com:1080" }),
    null,
  );
});

test("resolveScreenshotPath blocks symlink escapes and STATE_DIR state files", async () => {
  const root = await mkdtemp(join(tmpdir(), "ego-shot-test-"));
  try {
    const cwd = join(root, "work");
    const stateDir = join(root, "state");
    const outside = join(root, "outside");
    await mkdir(cwd, { recursive: true });
    await mkdir(stateDir, { recursive: true });
    await mkdir(outside, { recursive: true });
    await writeFile(join(stateDir, "spaces.json"), "{}");
    await writeFile(join(outside, "target.txt"), "keep");
    await symlink(outside, join(cwd, "link-dir"));
    await symlink(join(outside, "target.txt"), join(cwd, "link-file.png"));

    // Default screenshot goes into STATE_DIR/screenshots
    const def = await resolveScreenshotPath(undefined, { cwd, stateDir, screenshotDir: undefined });
    assert.ok(def.startsWith(join(stateDir, "screenshots") + "/"));

    // Direct write to STATE_DIR/spaces.json is refused
    await assert.rejects(
      () => resolveScreenshotPath(join(stateDir, "spaces.json"), { cwd, stateDir, screenshotDir: undefined }),
      /screenshot path must be under/,
    );

    // Symlink directory escape is refused
    await assert.rejects(
      () => resolveScreenshotPath("link-dir/out.png", { cwd, stateDir, screenshotDir: undefined }),
      /screenshot path must be under/,
    );

    // Symlink file overwrite is refused
    await assert.rejects(
      () => resolveScreenshotPath("link-file.png", { cwd, stateDir, screenshotDir: undefined }),
      /symlink/,
    );

    // Legitimate path inside cwd succeeds
    const ok = await resolveScreenshotPath("ok.png", { cwd, stateDir, screenshotDir: undefined });
    assert.equal(ok, join(cwd, "ok.png"));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("proxy uses TLS (never cleartext) for plain HTTP over https:// upstream", async () => {
  let received = Buffer.alloc(0);
  const fakeTlsUpstream = createNetServer((socket) => {
    socket.once("data", (chunk) => {
      received = chunk;
      socket.destroy();
    });
  });
  await new Promise((r) => fakeTlsUpstream.listen(0, "127.0.0.1", r));
  const upPort = fakeTlsUpstream.address().port;

  const proxy = await startForwardProxy({
    server: `https://127.0.0.1:${upPort}`,
    username: "",
    password: "super-secret-token",
  });
  try {
    const auth = "Basic " + Buffer.from(`${proxy.localUser}:${proxy.localPass}`).toString("base64");
    const status = await new Promise((resolve, reject) => {
      const req = httpRequest({
        host: "127.0.0.1",
        port: proxy.port,
        method: "GET",
        path: "http://example.com/",
        headers: { "proxy-authorization": auth },
      }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(status, 502);
    // First byte 0x16 indicates TLS handshake (ClientHello); no cleartext credentials sent.
    assert.ok(received.length > 0 && received[0] === 0x16, "expected TLS ClientHello");
    assert.ok(!received.toString("latin1").includes("Proxy-Authorization"));
    assert.ok(!received.toString("latin1").includes("super-secret-token"));
  } finally {
    await proxy.close();
    await new Promise((r) => fakeTlsUpstream.close(r));
  }
});

test("proxy converts upstream 407 to 502 and sends password-only upstream auth", async () => {
  let seenAuth = null;
  const fakeHttpUpstream = createHttpServer((req, res) => {
    seenAuth = req.headers["proxy-authorization"] ?? null;
    res.writeHead(407, { "proxy-authenticate": 'Basic realm="upstream"' });
    res.end();
  });
  fakeHttpUpstream.on("connect", (_req, socket) => {
    socket.end("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
  });
  await new Promise((r) => fakeHttpUpstream.listen(0, "127.0.0.1", r));
  const upPort = fakeHttpUpstream.address().port;

  const proxy = await startForwardProxy({
    server: `http://127.0.0.1:${upPort}`,
    username: "",
    password: "token-only",
  });
  try {
    const auth = "Basic " + Buffer.from(`${proxy.localUser}:${proxy.localPass}`).toString("base64");
    const httpStatus = await new Promise((resolve, reject) => {
      const req = httpRequest({
        host: "127.0.0.1",
        port: proxy.port,
        method: "GET",
        path: "http://example.com/",
        headers: { "proxy-authorization": auth },
      }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(httpStatus, 502);
    assert.equal(seenAuth, "Basic " + Buffer.from(":token-only").toString("base64"));

    const connectResp = await new Promise((resolve, reject) => {
      const sock = netConnect(proxy.port, "127.0.0.1", () => {
        sock.write(
          `CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: ${auth}\r\n\r\n`,
        );
      });
      let data = "";
      sock.on("data", (c) => { data += c.toString("latin1"); });
      sock.on("end", () => resolve(data));
      sock.on("error", reject);
    });
    assert.match(connectResp, /^HTTP\/1\.1 502 /);
  } finally {
    await proxy.close();
    await new Promise((r) => fakeHttpUpstream.close(r));
  }
});

test("direct guard proxy blocks private targets and fail-closed DNS results", async () => {
  const proxy = await startForwardProxy(null, {
    allowPrivate: false,
    dnsCheck: true,
    resolveDns: async (host) => {
      if (host === "empty.example") return [];
      if (host === "rebind.example") return [{ address: "169.254.169.254", family: 4 }];
      throw new Error("ENOTFOUND");
    },
  });
  try {
    const auth = "Basic " + Buffer.from(`${proxy.localUser}:${proxy.localPass}`).toString("base64");
    const sendConnect = (target, includeAuth = true) => new Promise((resolve, reject) => {
      const sock = netConnect(proxy.port, "127.0.0.1", () => {
        sock.write(
          `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n` +
          (includeAuth ? `Proxy-Authorization: ${auth}\r\n` : "") + "\r\n",
        );
      });
      let data = "";
      sock.on("data", (c) => { data += c.toString("latin1"); });
      sock.on("end", () => resolve(data));
      sock.on("error", reject);
    });

    assert.match(await sendConnect("example.com:443", false), /^HTTP\/1\.1 407 /);
    assert.match(await sendConnect("127.0.0.1:443"), /^HTTP\/1\.1 403 /);
    assert.match(await sendConnect("localhost.:443"), /^HTTP\/1\.1 403 /);
    assert.match(await sendConnect("example.com#127.0.0.1:22"), /^HTTP\/1\.1 (400|403) /);
    assert.match(await sendConnect("empty.example:443"), /^HTTP\/1\.1 403 /);
    assert.match(await sendConnect("rebind.example:443"), /^HTTP\/1\.1 403 /);
  } finally {
    await proxy.close();
  }
});

test("CdpClient rejects pending commands immediately when pipe closes or errors", async () => {
  const writer = new PassThrough();
  const reader = new PassThrough();
  const cdp = new CdpClient(writer, reader);
  const pending = cdp.send("Browser.getVersion", {}, undefined, 30000);
  reader.end();
  await assert.rejects(pending, /pipe closed/);
  await assert.rejects(cdp.send("Browser.getVersion"), /pipe closed/);
});
