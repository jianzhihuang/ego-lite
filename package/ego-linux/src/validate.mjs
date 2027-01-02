// URL validation for the Linux host.
//
// The agent script is trusted code, but the URLs it is told to open often
// come from untrusted page content or user messages. Navigating the host
// browser to loopback/private addresses would turn it into an SSRF proxy
// against the machine it runs on, so private targets are refused unless
// the operator explicitly opts in with EGO_ALLOW_PRIVATE=1 (local
// development). The same check runs on every network request via CDP
// Fetch interception (see host.mjs), so redirects and subresources are
// covered too, not just the first page.goto().
//
// Residual gap: a public hostname whose DNS resolves to a private
// address (rebinding) passes the string check. When an upstream egress
// proxy is configured it resolves names itself; without one, set
// EGO_DNS_CHECK=1 to resolve and check A/AAAA records before each
// request (breaks fake-IP proxy environments, hence opt-in).

import { isIP } from "node:net";

const BLOCKED_SUFFIXES = [".local", ".internal", ".lan", ".home", ".localhost"];

function isPrivateIpv4(a, b) {
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224 // multicast 224/4 and reserved 240/4
  );
}

// Parse an IPv6 literal into eight 16-bit groups, or null.
export function parseIpv6(host) {
  let h = host.toLowerCase();
  // Embedded IPv4 tail, e.g. ::ffff:127.0.0.1 (URL may keep this form).
  const v4 = h.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const [a, b, c, d] = v4[1].split(".").map(Number);
    if ([a, b, c, d].some((n) => n > 255)) return null;
    h = h.slice(0, -v4[1].length) +
      ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
  }
  const parts = h.split("::");
  if (parts.length > 2) return null;
  const [left, right] = parts;
  const parse = (s) => {
    if (!s) return [];
    const tokens = s.split(":");
    if (tokens.some((t) => !/^[0-9a-f]{1,4}$/.test(t))) return [NaN];
    return tokens.map((g) => parseInt(g, 16));
  };
  let groups;
  if (right === undefined) {
    groups = parse(left);
  } else {
    const l = parse(left);
    const r = parse(right);
    const missing = 8 - l.length - r.length;
    if (missing < 1) return null;
    groups = [...l, ...Array(missing).fill(0), ...r];
  }
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g) || g > 0xffff)) {
    return null;
  }
  return groups;
}

export function isPrivateIp(host) {
  const kind = isIP(host);
  if (kind === 4) {
    const [a, b] = host.split(".").map(Number);
    return isPrivateIpv4(a, b);
  }
  if (kind === 6) {
    const g = parseIpv6(host);
    if (!g) return true; // unparseable literal: refuse
    const embeddedV4 = () => isPrivateIpv4(g[6] >> 8, g[6] & 0xff);
    if (g.every((x) => x === 0)) return true;               // ::
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1
    if ((g[0] & 0xffc0) === 0xfe80) return true;            // fe80::/10 link-local
    if ((g[0] & 0xfe00) === 0xfc00) return true;            // fc00::/7 unique-local
    if ((g[0] & 0xffc0) === 0xfec0) return true;            // fec0::/10 site-local (deprecated)
    if ((g[0] & 0xff00) === 0xff00) return true;            // ff00::/8 multicast
    if (g[0] === 0x0100 && g.slice(1, 4).every((x) => x === 0)) return true; // 100::/64 discard
    // ::ffff:0:0/96 IPv4-mapped, ::ffff:0:0:0/96 IPv4-translated (RFC 2765),
    // ::/96 IPv4-compatible, 64:ff9b::/96 and 64:ff9b:1::/48 NAT64,
    // 2002::/16 6to4: judge the embedded IPv4.
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return embeddedV4();
    if (g.slice(0, 4).every((x) => x === 0) && g[4] === 0xffff && g[5] === 0) {
      return embeddedV4();
    }
    if (g.slice(0, 6).every((x) => x === 0)) return embeddedV4();
    if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) {
      return embeddedV4();
    }
    if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 1) return true;
    if (g[0] === 0x2002) return isPrivateIpv4(g[1] >> 8, g[1] & 0xff);
    return false;
  }
  return false;
}

export function validateNavigationUrl(raw, { allowPrivate = false } = {}) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`invalid URL: ${raw}`);
  }
  if (url.protocol === "about:" && url.href === "about:blank") return url.href;
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`blocked URL scheme: ${url.protocol}`);
  }
  if (url.username || url.password) {
    throw new Error("URLs with embedded credentials are blocked");
  }
  // Strip brackets and trailing dots: "localhost." and
  // "metadata.google.internal." must not slip past the suffix check.
  const host = url.hostname.toLowerCase()
    .replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  if (!allowPrivate) {
    if (host === "localhost" || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
      throw new Error(`blocked private hostname: ${host} (set EGO_ALLOW_PRIVATE=1 for local development)`);
    }
    if (isIP(host) && isPrivateIp(host)) {
      throw new Error(`blocked private IP: ${host} (set EGO_ALLOW_PRIVATE=1 for local development)`);
    }
    if (!isIP(host) && !host.includes(".")) {
      // Single-label names (http://metadata/, http://redis/) resolve via
      // search domains / container DNS to internal services.
      throw new Error(`blocked single-label hostname: ${host} (set EGO_ALLOW_PRIVATE=1 for local development)`);
    }
    if (port !== 80 && port !== 443) {
      throw new Error(`blocked non-standard port: ${port} (set EGO_ALLOW_PRIVATE=1 for local development)`);
    }
  }
  return url.href;
}

// Validate a proxy CONNECT target ("host:port") with the same rules.
export function validateConnectTarget(target, { allowPrivate = false } = {}) {
  if (typeof target !== "string" || /[\s\x00-\x1f\x7f]/.test(target)) {
    throw new Error("invalid CONNECT target");
  }
  // Reject URL delimiter characters (/, ?, #, \, @, %) in the host portion so
  // crafted targets cannot hide a port inside a URL fragment, query, or path.
  const match = target.match(/^(\[[0-9a-fA-F:.]+\]|[^:/?#\\@%]+):(\d{1,5})$/);
  if (!match) throw new Error("invalid CONNECT target");
  const port = Number(match[2]);
  if (port < 1 || port > 65535 || String(port) !== match[2]) {
    throw new Error("invalid CONNECT target");
  }
  const candidate = `https://${match[1]}${port === 443 ? "" : `:${port}`}/`;
  validateNavigationUrl(candidate, { allowPrivate });
  const parsed = new URL(candidate);
  if (parsed.pathname !== "/" || parsed.search || parsed.hash ||
      parsed.username || parsed.password) {
    throw new Error("invalid CONNECT target");
  }
  return { host: parsed.hostname, port };
}
