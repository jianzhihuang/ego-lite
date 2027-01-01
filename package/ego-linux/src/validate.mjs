// URL validation for the Linux host.
//
// The agent script is trusted code, but the URLs it is told to open often
// come from untrusted page content or user messages. Navigating the host
// browser to loopback/private addresses would turn it into an SSRF proxy
// against the machine it runs on, so private targets are refused unless the
// operator explicitly opts in with EGO_ALLOW_PRIVATE=1 (local development).

import { isIP } from "node:net";

const BLOCKED_SUFFIXES = [".local", ".internal", ".lan", ".home", ".localhost"];

function isPrivateIp(host) {
  const kind = isIP(host);
  if (kind === 4) {
    const [a, b] = host.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 240
    );
  }
  if (kind === 6) {
    const h = host.toLowerCase();
    return (
      h === "::1" || h === "::" ||
      h.startsWith("fe8") || h.startsWith("fe9") ||
      h.startsWith("fea") || h.startsWith("feb") ||
      h.startsWith("fc") || h.startsWith("fd") ||
      h.startsWith("::ffff:127.") || h.startsWith("::ffff:10.") ||
      h.startsWith("::ffff:192.168.")
    );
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
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  if (!allowPrivate) {
    if (host === "localhost" || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
      throw new Error(`blocked private hostname: ${host} (set EGO_ALLOW_PRIVATE=1 for local development)`);
    }
    if (isPrivateIp(host)) {
      throw new Error(`blocked private IP: ${host} (set EGO_ALLOW_PRIVATE=1 for local development)`);
    }
    if (port !== 80 && port !== 443) {
      throw new Error(`blocked non-standard port: ${port} (set EGO_ALLOW_PRIVATE=1 for local development)`);
    }
  }
  return url.href;
}
