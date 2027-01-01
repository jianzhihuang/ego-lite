// Loopback forwarding proxy for environments whose egress proxy requires
// authentication (for example a cloud VM). Chromium cannot read proxy
// credentials from the environment, and putting them in --proxy-server
// would expose them in the process table. Instead the host listens on
// 127.0.0.1, Chromium talks to it without credentials, and the host adds
// Proxy-Authorization when tunnelling to the upstream from the
// environment. Credentials live only in this process's memory: never in
// argv, never on disk, never logged.

import { createServer, connect } from "node:net";

export function startForwardProxy(upstream) {
  const auth = upstream.username
    ? "Basic " + Buffer.from(`${upstream.username}:${upstream.password}`).toString("base64")
    : null;
  const upstreamUrl = new URL(upstream.server);

  const server = createServer((client) => {
    client.once("data", (chunk) => {
      const text = chunk.toString("latin1");
      const [requestLine, ...headerLines] = text.split("\r\n");
      const [method, target] = requestLine.split(" ");
      const socket = connect(
        Number(upstreamUrl.port || 3128), upstreamUrl.hostname,
      );
      socket.once("error", () => client.destroy());
      client.once("error", () => socket.destroy());
      socket.once("connect", () => {
        if (method === "CONNECT") {
          socket.write(
            `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n` +
            (auth ? `Proxy-Authorization: ${auth}\r\n` : "") +
            "Proxy-Connection: keep-alive\r\n\r\n",
          );
          // Relay the upstream response head, then pipe both ways. Any
          // bytes after the client's header block belong to the tunnel.
          const rest = chunk.subarray(text.indexOf("\r\n\r\n") + 4);
          let head = Buffer.alloc(0);
          const onData = (data) => {
            head = Buffer.concat([head, data]);
            const end = head.indexOf("\r\n\r\n");
            if (end === -1) return;
            socket.off("data", onData);
            client.write(head.subarray(0, end + 4));
            const tail = head.subarray(end + 4);
            if (tail.length) client.write(tail);
            if (rest.length) socket.write(rest);
            socket.pipe(client);
            client.pipe(socket);
          };
          socket.on("data", onData);
        } else {
          // Plain HTTP: forward the request as-is plus proxy auth.
          const headers = headerLines.filter(
            (line) => line && !/^proxy-authorization:/i.test(line),
          );
          socket.write(
            `${requestLine}\r\n${headers.join("\r\n")}\r\n` +
            (auth ? `Proxy-Authorization: ${auth}\r\n` : "") + "\r\n",
          );
          const rest = chunk.subarray(text.indexOf("\r\n\r\n") + 4);
          if (rest.length) socket.write(rest);
          socket.pipe(client);
          client.pipe(socket);
        }
      });
    });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve({
        port: server.address().port,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}
