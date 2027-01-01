// Loopback forwarding proxy for environments whose egress proxy requires
// authentication (for example a cloud VM). Chromium cannot read proxy
// credentials from the environment, and putting them in --proxy-server
// would expose them in the process table. Instead the host listens on
// 127.0.0.1, Chromium talks to it with a random per-run credential
// (answered over CDP Fetch.authRequired, never in argv), and the host
// adds the real Proxy-Authorization when tunnelling upstream.
//
// Upstream credentials live only in this process's memory: never in
// argv, never on disk, never logged. CONNECT targets and plain-HTTP
// URLs go through the same SSRF validation as page navigation. Parsing
// is left to node:http; nothing here hand-splits raw TCP chunks.

import { createServer, request as httpRequest } from "node:http";
import { connect as netConnect } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { validateConnectTarget, validateNavigationUrl } from "./validate.mjs";

const MAX_HEAD_BYTES = 64 * 1024;
const SOCKET_TIMEOUT_MS = 30000;

function sameSecret(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function startForwardProxy(upstream, { allowPrivate = false } = {}) {
  const upstreamUrl = new URL(upstream.server);
  const upstreamAuth = upstream.username
    ? "Basic " + Buffer.from(`${upstream.username}:${upstream.password}`).toString("base64")
    : null;
  // Random credential only this run's Chromium knows (via CDP).
  const localUser = "ego";
  const localPass = randomBytes(24).toString("base64url");
  const localAuth = "Basic " + Buffer.from(`${localUser}:${localPass}`).toString("base64");

  const authorized = (req) => {
    const header = req.headers["proxy-authorization"] ?? "";
    return sameSecret(header, localAuth);
  };

  const server = createServer((req, res) => {
    // Plain HTTP through the proxy: absolute-form URL.
    if (!authorized(req)) {
      res.writeHead(407, { "proxy-authenticate": 'Basic realm="ego-linux"' });
      res.end();
      return;
    }
    try {
      validateNavigationUrl(req.url, { allowPrivate });
    } catch {
      res.writeHead(403);
      res.end();
      return;
    }
    const headers = { ...req.headers };
    delete headers["proxy-authorization"];
    delete headers["proxy-connection"];
    if (upstreamAuth) headers["proxy-authorization"] = upstreamAuth;
    const upstreamReq = httpRequest({
      host: upstreamUrl.hostname,
      port: Number(upstreamUrl.port || 3128),
      method: req.method,
      path: req.url,
      headers,
      timeout: SOCKET_TIMEOUT_MS,
    }, (upstreamRes) => {
      res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
      upstreamRes.pipe(res);
    });
    upstreamReq.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(upstreamReq);
  });

  server.on("connect", (req, clientSocket, head) => {
    clientSocket.setTimeout(SOCKET_TIMEOUT_MS, () => clientSocket.destroy());
    if (!authorized(req)) {
      clientSocket.end(
        "HTTP/1.1 407 Proxy Authentication Required\r\n" +
        'Proxy-Authenticate: Basic realm="ego-linux"\r\n\r\n',
      );
      return;
    }
    try {
      validateConnectTarget(req.url, { allowPrivate });
    } catch {
      clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const port = Number(upstreamUrl.port || 3128);
    const socket = upstreamUrl.protocol === "https:"
      ? tlsConnect({ host: upstreamUrl.hostname, port, servername: upstreamUrl.hostname })
      : netConnect(port, upstreamUrl.hostname);
    socket.setTimeout(SOCKET_TIMEOUT_MS, () => socket.destroy());
    socket.once("error", () => clientSocket.destroy());
    clientSocket.once("error", () => socket.destroy());
    socket.once(upstreamUrl.protocol === "https:" ? "secureConnect" : "connect", () => {
      socket.write(
        `CONNECT ${req.url} HTTP/1.1\r\nHost: ${req.url}\r\n` +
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
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}
