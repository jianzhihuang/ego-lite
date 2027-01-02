// CDP client over --remote-debugging-pipe (inherited FDs 3/4).
//
// No TCP listener at all: nothing for another local process to connect
// to, no port to race for, no Origin check to get wrong. Messages are
// NUL-delimited JSON, per Chromium's pipe transport.

export class CdpClient {
  constructor(writeStream, readStream) {
    this.writeStream = writeStream;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.closed = false;
    let buffer = Buffer.alloc(0);
    readStream.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      let index;
      while ((index = buffer.indexOf(0)) !== -1) {
        const raw = buffer.subarray(0, index).toString("utf8");
        buffer = buffer.subarray(index + 1);
        if (!raw) continue;
        let msg;
        try { msg = JSON.parse(raw); } catch { continue; }
        this.dispatch(msg);
      }
    });
    readStream.on("error", (err) => this.failAll(err));
    readStream.on("end", () => this.failAll(new Error("CDP pipe closed")));
    readStream.on("close", () => this.failAll(new Error("CDP pipe closed")));
    writeStream.on("error", (err) => this.failAll(err));
  }

  failAll(error) {
    this.closed = true;
    for (const [id, entry] of this.pending) {
      this.pending.delete(id);
      entry.reject(error);
    }
  }

  dispatch(msg) {
    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const { resolve, reject } = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
      else resolve(msg.result ?? {});
      return;
    }
    if (msg.method) {
      for (const fn of [...(this.listeners.get(msg.method) ?? [])]) {
        try { fn(msg.params ?? {}, msg.sessionId); } catch { /* not fatal */ }
      }
    }
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, new Set());
    this.listeners.get(method).add(fn);
    return () => this.listeners.get(method)?.delete(fn);
  }

  send(method, params = {}, sessionId = undefined, timeoutMs = 60000) {
    if (this.closed) {
      return Promise.reject(new Error(`CDP ${method} failed: pipe closed`));
    }
    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timeout after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      try {
        this.writeStream.write(JSON.stringify(payload) + "\0");
      } catch (err) {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(err);
      }
    });
  }

  waitFor(method, { sessionId, timeoutMs = 30000, predicate } = {}) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        off();
        reject(new Error(`waitFor ${method} timeout`));
      }, timeoutMs);
      const off = this.on(method, (params, sid) => {
        if (sessionId && sid !== sessionId) return;
        if (predicate && !predicate(params)) return;
        clearTimeout(timer);
        off();
        resolve(params);
      });
    });
  }

  close() {
    this.failAll(new Error("CDP client closed"));
    try { this.writeStream.end(); } catch { /* already closed */ }
  }
}
