import assert from "node:assert/strict";
import test from "node:test";
import { validateConnectTarget, validateNavigationUrl } from "./validate.mjs";
import { launchArgs } from "./host.mjs";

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
  process.env.EGO_ALLOW_NO_SANDBOX = "1";
  const args = launchArgs({ profileDir: "/tmp/profile" });
  assert.ok(args.includes("--remote-debugging-pipe"));
  assert.ok(!args.some((a) => a.startsWith("--remote-debugging-port")));
  assert.ok(!args.some((a) => a.includes("allow-origins")));
  assert.ok(!args.includes("--disable-web-security"));
  assert.ok(!args.includes("--ignore-certificate-errors"));
});

test("mapped IPv6, trailing dots, single labels, multicast are blocked", () => {
  for (const url of [
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:10.0.0.1]/",
    "http://[64:ff9b::127.0.0.1]/",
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
});

test("CONNECT targets get the same SSRF rules", () => {
  assert.deepEqual(validateConnectTarget("example.com:443"),
    { host: "example.com", port: 443 });
  for (const target of ["127.0.0.1:443", "example.com:22",
    "localhost.:443", "metadata:443", "example.com", "a b:443"]) {
    assert.throws(() => validateConnectTarget(target), undefined, target);
  }
});
