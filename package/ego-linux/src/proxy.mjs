// Loopback proxy for the Linux host.
//
// In upstream mode (cloud VMs whose egress proxy requires auth), Chromium
// talks to 127.0.0.1 with a random per-run credential (answered over CDP
// Fetch.authRequired, never in argv), and this proxy adds the real
// Proxy-Authorization when forwarding upstream. Upstream credentials live
// only in this process's memory: never in argv, never on disk, never logged.
//
// In direct mode (upstream === null), this proxy still enforces SSRF
// validation on every HTTP request and CONNECT tunnel (covering WebSockets,
// popups, and workers), and when dnsCheck is enabled resolves DNS fail-closed
// and connects directly to the validated IP to prevent DNS rebinding.
// Parsing is left to node:http; nothing here hand-splits raw TCP chunks.

import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as netConnect, isIP } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { lookup } from "node:dns/promises";
import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  isPrivateIp,
  validateConnectTarget,
  validateNavigationUrl,
} from "./validate.mjs";

const MAX_HEAD_BYTES = 64 * 1024;
const SOCKET_TIMEOUT_MS = 30000;

function sameSecret(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function defaultProxyPort(url) {
  if (url.port) return Number(url.port);
  return url.protocol === "https:" ? 443 : 3128;
}

export function startForwardProxy(
  upstream = null,
  { allowPrivate = false, dnsCheck = false, resolveDns = lookup, tlsCa } = {},
) {
  let upstreamUrl = null;
  let upstreamPort = null;
  let upstreamIsTls = false;
  let upstreamServername = null;
  let upstreamAuth = null;

  if (upstream) {
    upstreamUrl = new URL(upstream.server);
    if (upstreamUrl.protocol !== "http:" && upstreamUrl.protocol !== "https:") {
      throw new Error(`unsupported upstream proxy protocol: ${upstreamUrl.protocol}`);
    }
    upstreamIsTls = upstreamUrl.protocol === "https:";
    upstreamPort = defaultProxyPort(upstreamUrl);
    const bareUpstream = upstreamUrl.hostname.replace(/^\[|\]$/g, "");
    if (upstreamIsTls && !isIP(bareUpstream)) {
      upstreamServername = bareUpstream;
    }
    if (upstream.username || upstream.password) {
      upstreamAuth = "Basic " +
        Buffer.from(`${upstream.username ?? ""}:${upstream.password ?? ""}`).toString("base64");
    }
  }

  // Random credential only this run's Chromium knows (via CDP).
  const localUser = "ego";
  const localPass = randomBytes(24).toString("base64url");
  const localAuth = "Basic " + Buffer.from(`${localUser}:${localPass}`).toString("base64");

  const authorized = (req) => {
    const header = req.headers["proxy-authorization"] ?? "";
    return sameSecret(header, localAuth);
  };

  async function resolveDirectTarget(bareHost) {
    const ipKind = isIP(bareHost);
    if (ipKind) {
      if (!allowPrivate && isPrivateIp(bareHost)) {
        throw new Error(`blocked private IP: ${bareHost}`);
      }
      return { address: bareHost, family: ipKind };
    }
    if (!dnsCheck || allowPrivate) {
      return { address: bareHost };
    }
    const records = await resolveDns(bareHost, { all: true });
    if (!Array.isArray(records) || records.length === 0 ||
        records.some((r) => isPrivateIp(r.address))) {
      throw new Error(`blocked DNS resolution for ${bareHost}`);
    }
    return { address: records[0].address, family: records[0].family };
  }

  const server = createServer(async (req, res) => {
    // Plain HTTP through the proxy: absolute-form URL.
    if (!authorized(req)) {
      res.writeHead(407, { "proxy-authenticate": 'Basic realm="ego-linux"' });
      res.end();
      return;
    }
    let cleanUrl;
    try {
      cleanUrl = validateNavigationUrl(req.url, { allowPrivate });
    } catch {
      res.writeHead(403);
      res.end();
      return;
    }

    const headers = { ...req.headers };
    delete headers["proxy-authorization"];
    delete headers["proxy-connection"];

    let upstreamReq;
    if (upstreamUrl) {
      if (upstreamAuth) headers["proxy-authorization"] = upstreamAuth;
      const makeRequest = upstreamIsTls ? httpsRequest : httpRequest;
      upstreamReq = makeRequest({
        host: upstreamUrl.hostname.replace(/^\[|\]$/g, ""),
        port: upstreamPort,
        method: req.method,
        path: cleanUrl,
        headers,
        timeout: SOCKET_TIMEOUT_MS,
        ...(upstreamServername ? { servername: upstreamServername } : {}),
        ...(upstreamIsTls && tlsCa ? { ca: tlsCa } : {}),
      }, (upstreamRes) => {
        if (upstreamRes.statusCode === 407) {
          upstreamRes.resume();
          res.writeHead(502);
          res.end();
          return;
        }
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      });
    } else {
      const dest = new URL(cleanUrl);
      if (dest.protocol !== "http:") {
        res.writeHead(403);
        res.end();
        return;
      }
      let target;
      try {
        target = await resolveDirectTarget(dest.hostname.replace(/^\[|\]$/g, ""));
      } catch {
        res.writeHead(403);
        res.end();
        return;
      }
      headers.host = dest.host;
      upstreamReq = httpRequest({
        host: target.address,
        port: Number(dest.port || 80),
        ...(target.family ? { family: target.family } : {}),
        method: req.method,
        path: `${dest.pathname}${dest.search}`,
        headers,
        timeout: SOCKET_TIMEOUT_MS,
      }, (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      });
    }

    upstreamReq.on("timeout", () => {
      upstreamReq.destroy(new Error("upstream request timeout"));
    });
    upstreamReq.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.on("error", () => upstreamReq.destroy());
    res.on("close", () => {
      if (!res.writableEnded) upstreamReq.destroy();
    });
    req.pipe(upstreamReq);
  });

  server.on("connect", async (req, clientSocket, head) => {
    clientSocket.setTimeout(SOCKET_TIMEOUT_MS, () => clientSocket.destroy());
    if (!authorized(req)) {
      clientSocket.end(
        "HTTP/1.1 407 Proxy Authentication Required\r\n" +
        'Proxy-Authenticate: Basic realm="ego-linux"\r\n\r\n',
      );
      return;
    }
    let validated;
    try {
      validated = validateConnectTarget(req.url, { allowPrivate });
    } catch {
      clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const authority = `${validated.host}:${validated.port}`;

    if (!upstreamUrl) {
      let target;
      try {
        target = await resolveDirectTarget(validated.host.replace(/^\[|\]$/g, ""));
      } catch {
        clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
        return;
      }
      const socket = netConnect({
        host: target.address,
        port: validated.port,
        ...(target.family ? { family: target.family } : {}),
      });
      socket.setTimeout(SOCKET_TIMEOUT_MS, () => socket.destroy());
      socket.once("error", () => clientSocket.destroy());
      clientSocket.once("error", () => socket.destroy());
      socket.once("connect", () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head?.length) socket.write(head);
        socket.setTimeout(0);
        clientSocket.setTimeout(0);
        socket.pipe(clientSocket);
        clientSocket.pipe(socket);
      });
      return;
    }

    const socket = upstreamIsTls
      ? tlsConnect({
          host: upstreamUrl.hostname.replace(/^\[|\]$/g, ""),
          port: upstreamPort,
          ...(upstreamServername ? { servername: upstreamServername } : {}),
          ...(tlsCa ? { ca: tlsCa } : {}),
        })
      : netConnect(upstreamPort, upstreamUrl.hostname.replace(/^\[|\]$/g, ""));
    socket.setTimeout(SOCKET_TIMEOUT_MS, () => socket.destroy());
    socket.once("error", () => clientSocket.destroy());
    clientSocket.once("error", () => socket.destroy());
    socket.once(upstreamIsTls ? "secureConnect" : "connect", () => {
      socket.write(
        `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n` +
        (upstreamAuth ? `Proxy-Authorization: ${upstreamAuth}\r\n` : "") +
        "Proxy-Connection: keep-alive\r\n\r\n",
      );
      let buffer = Buffer.alloc(0);
      const onData = (data) => {
        buffer = Buffer.concat([buffer, data]);
        if (buffer.length > MAX_HEAD_BYTES) {
          socket.destroy();
          clientSocket.destroy();
          return;
        }
        const end = buffer.indexOf("\r\n\r\n");
        if (end === -1) return;
        socket.off("data", onData);
        const lineEnd = buffer.indexOf("\r\n");
        const statusLine = buffer.subarray(0, lineEnd === -1 ? end : lineEnd).toString("latin1");
        const statusMatch = statusLine.match(/^HTTP\/1\.[01]\s+(\d{3})\b/);
        const status = statusMatch ? Number(statusMatch[1]) : 502;
        if (status !== 200) {
          // Never relay upstream 407 to Chromium (avoid auth loop) or pipe data
          // through a refused tunnel.
          if (status === 407 || !statusMatch) {
            clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
          } else {
            clientSocket.end(buffer.subarray(0, end + 4));
          }
          socket.destroy();
          return;
        }
        clientSocket.write(buffer.subarray(0, end + 4));
        const tail = buffer.subarray(end + 4);
        if (tail.length) clientSocket.write(tail);
        if (head?.length) socket.write(head);
        socket.setTimeout(0);
        clientSocket.setTimeout(0);
        socket.pipe(clientSocket);
        clientSocket.pipe(socket);
      };
      socket.on("data", onData);
    });
  });

  server.maxHeadersCount = 100;
  server.headersTimeout = SOCKET_TIMEOUT_MS;
  server.requestTimeout = SOCKET_TIMEOUT_MS;

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve({
        port: server.address().port,
        localUser,
        localPass,
        close: () => new Promise((r) => {
          server.closeAllConnections?.();
          server.close(r);
        }),
      });
    });
  });
}
