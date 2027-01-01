// Minimal CDP client over Node's built-in WebSocket (Node >= 22).
// The endpoint is always loopback; see host.mjs for launch flags.

export class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect(timeoutMs = 15000) {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("CDP connect timeout")), timeoutMs);
      this.ws.addEventListener("open", () => { clearTimeout(timer); resolve(); }, { once: true });
      this.ws.addEventListener("error", (e) => {
        clearTimeout(timer);
        reject(new Error(`CDP connect failed: ${e.message ?? "websocket error"}`));
      }, { once: true });
    });
    this.ws.addEventListener("message", (event) => {
      let msg;
      try { msg = JSON.parse(event.data); } catch { return; }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result ?? {});
        return;
      }
      if (msg.method) {
        for (const fn of this.listeners.get(msg.method) ?? []) {
          try { fn(msg.params ?? {}, msg.sessionId); } catch { /* listener errors are not fatal */ }
        }
      }
    });
    return this;
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  send(method, params = {}, sessionId = undefined, timeoutMs = 60000) {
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
      this.ws.send(JSON.stringify(payload));
    });
  }

  waitFor(method, { sessionId, timeoutMs = 30000, predicate } = {}) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`waitFor ${method} timeout`)), timeoutMs);
      this.on(method, (params, sid) => {
        if (sessionId && sid !== sessionId) return;
        if (predicate && !predicate(params)) return;
        clearTimeout(timer);
        resolve(params);
      });
    });
  }

  close() {
    try { this.ws?.close(); } catch { /* already closed */ }
  }
}
