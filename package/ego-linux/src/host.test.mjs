import assert from "node:assert/strict";
import test from "node:test";
import { validateNavigationUrl } from "./validate.mjs";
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

test("launch args keep CDP loopback-only without a wildcard origin", () => {
  const args = launchArgs({ port: 9222, profileDir: "/tmp/profile" });
  assert.ok(args.includes("--remote-debugging-address=127.0.0.1"));
  assert.ok(args.includes("--remote-allow-origins=http://127.0.0.1"));
  assert.ok(!args.some((a) => a.includes("allow-origins=*")));
  assert.ok(!args.includes("--disable-web-security"));
  assert.ok(!args.includes("--ignore-certificate-errors"));
});
