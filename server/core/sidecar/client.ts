import net from "node:net";
import {
  SidecarRpcError, SidecarTimeoutError, SidecarUnavailableError, RPC_AUTH, RPC_RESPONSE_TOO_LARGE,
  parseSidecarErrorKind,
} from "./errors.js";

const NEWLINE = 0x0a;
/** The sidecar writes `{"jsonrpc":"2.0","id":N,` first, so the id sits in the first bytes of every response line. */
const ID_PREFIX = /^\{"jsonrpc":"2\.0","id":(\d+)[,}]/;
const ID_PREFIX_BYTES = 96;

/** Request id of a response line from its first bytes (`parts` then `tail`), without joining or decoding the line. */
function responseId(parts: Buffer[], tail: Buffer): number | undefined {
  const head: Buffer[] = [];
  let n = 0;
  for (const p of [...parts, tail]) {
    const piece = p.subarray(0, ID_PREFIX_BYTES - n);
    head.push(piece);
    n += piece.length;
    if (n >= ID_PREFIX_BYTES) break;
  }
  const m = ID_PREFIX.exec(Buffer.concat(head).toString("latin1"));
  return m ? Number(m[1]) : undefined;
}

export interface SidecarClientOptions {
  socketPath: string;
  /** Hex/base64 secret, sent as params.auth on every request. */
  secret: string;
  /** Default per-call deadline (sidecar's own upstream timeout is 30 s). */
  timeoutMs?: number;
  connectTimeoutMs?: number;
  maxLineBytes?: number;
}

interface Pending {
  method: string;
  resolve: (v: unknown) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout;
}

/**
 * Newline-delimited JSON-RPC 2.0 client over a Unix domain socket.
 * One lazily (re)established connection; requests are multiplexed by id.
 * The secret is only ever written to the socket, never logged or included in errors.
 */
export class SidecarClient {
  private sock: net.Socket | null = null;
  private connecting: Promise<net.Socket> | null = null;
  private pending = new Map<number, Pending>();
  private nextId = 1;
  private secret: string;
  private closed = false;
  private readonly timeoutMs: number;
  private readonly connectTimeoutMs: number;
  private readonly maxLine: number;

  constructor(private readonly opts: SidecarClientOptions) {
    this.secret = opts.secret;
    this.timeoutMs = opts.timeoutMs ?? 35_000;
    this.connectTimeoutMs = opts.connectTimeoutMs ?? 3_000;
    this.maxLine = opts.maxLineBytes ?? 64 * 1024 * 1024;
  }

  /** Switch to a new secret (sidecar restarted) and drop the old connection. */
  setSecret(secret: string): void {
    this.secret = secret;
    this.reset(new SidecarUnavailableError("Sidecar restarted"));
  }

  /** Drop the connection and fail all in-flight calls. Client may be reused afterwards. */
  reset(reason: Error = new SidecarUnavailableError("Sidecar connection reset")): void {
    const s = this.sock;
    this.sock = null;
    this.connecting = null;
    if (s) { s.removeAllListeners(); s.on("error", () => {}); s.destroy(); }
    this.failAll(reason);
  }

  close(): void {
    this.closed = true;
    this.reset(new SidecarUnavailableError("Sidecar client closed"));
  }

  private failAll(e: Error): void {
    const all = [...this.pending.values()];
    this.pending.clear();
    for (const p of all) { clearTimeout(p.timer); p.reject(e); }
  }

  private connect(): Promise<net.Socket> {
    if (this.closed) return Promise.reject(new SidecarUnavailableError("Sidecar client closed"));
    if (this.sock && !this.sock.destroyed) return Promise.resolve(this.sock);
    if (this.connecting) return this.connecting;
    const p = new Promise<net.Socket>((resolve, reject) => {
      const s = net.createConnection({ path: this.opts.socketPath });
      const timer = setTimeout(() => { s.destroy(); reject(new SidecarUnavailableError("Sidecar connect timed out")); }, this.connectTimeoutMs);
      s.once("error", () => { clearTimeout(timer); s.destroy(); reject(new SidecarUnavailableError("Cannot connect to sidecar")); });
      s.once("connect", () => {
        clearTimeout(timer);
        s.removeAllListeners("error");
        this.attach(s);
        this.sock = s;
        resolve(s);
      });
    }).finally(() => { if (this.connecting === p) this.connecting = null; });
    this.connecting = p;
    return p;
  }

  /**
   * Splits the byte stream into lines in linear time: each chunk is scanned once for the newline, the unfinished
   * tail is kept as Buffers and a line is joined and decoded only when it completes (so a multi-byte character
   * split across chunks is never decoded half-way).
   */
  private attach(s: net.Socket): void {
    let parts: Buffer[] = [];
    let size = 0;
    let skipping = false; // discarding the rest of an oversized line
    s.on("data", (chunk: Buffer) => {
      let start = 0;
      while (start < chunk.length) {
        const nl = chunk.indexOf(NEWLINE, start);
        const end = nl < 0 ? chunk.length : nl;
        if (skipping) {
          if (nl < 0) return;
          skipping = false;
          start = nl + 1;
          continue;
        }
        if (size + (end - start) > this.maxLine) {
          // Last resort; the sidecar keeps its own responses below this limit. If the request id can be read from the
          // head of the line only that request fails and the rest of the line is skipped. Otherwise the stream cannot
          // be trusted any more: drop the connection and fail every pending call.
          const id = responseId(parts, chunk.subarray(start, end));
          if (id === undefined) { this.drop(s, new SidecarUnavailableError("Sidecar response too large")); return; }
          this.failOne(id, new SidecarRpcError(RPC_RESPONSE_TOO_LARGE, "Sidecar response too large"));
          parts = [];
          size = 0;
          if (nl < 0) { skipping = true; return; }
          start = nl + 1;
          continue;
        }
        if (nl < 0) {
          parts.push(chunk.subarray(start));
          size += end - start;
          return;
        }
        const last = chunk.subarray(start, nl);
        const line = (parts.length ? Buffer.concat([...parts, last]) : last).toString("utf8").trim();
        parts = [];
        size = 0;
        start = nl + 1;
        if (line) this.onLine(line);
      }
    });
    const gone = () => this.drop(s, new SidecarUnavailableError("Sidecar connection closed"));
    s.on("error", gone);
    s.on("close", gone);
  }

  private drop(s: net.Socket, reason: Error): void {
    if (this.sock === s) this.sock = null;
    s.removeAllListeners();
    s.on("error", () => {});
    s.destroy();
    this.failAll(reason);
  }

  private failOne(id: number, e: Error): void {
    const p = this.pending.get(id);
    if (!p) return;
    this.pending.delete(id);
    clearTimeout(p.timer);
    p.reject(e);
  }

  private onLine(line: string): void {
    let msg: { id?: unknown; result?: unknown; error?: { code?: number; message?: string; data?: { kind?: unknown } } };
    try { msg = JSON.parse(line); } catch { return; }
    if (typeof msg.id !== "number") return;
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    clearTimeout(p.timer);
    if (msg.error) {
      const code = Number(msg.error.code ?? -32603);
      p.reject(new SidecarRpcError(code, String(msg.error.message ?? "Sidecar error"), parseSidecarErrorKind(msg.error.data?.kind)));
      if (code === RPC_AUTH) this.reset(new SidecarUnavailableError("Sidecar authentication failed"));
    } else {
      p.resolve(msg.result);
    }
  }

  async call<T = unknown>(method: string, params: Record<string, unknown> = {}, timeoutMs = this.timeoutMs): Promise<T> {
    const sock = await this.connect();
    const id = this.nextId++;
    // auth is spread last so callers can never override it.
    const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params: { ...params, auth: this.secret } }) + "\n";
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new SidecarTimeoutError(method));
      }, timeoutMs);
      timer.unref?.();
      this.pending.set(id, { method, resolve: resolve as (v: unknown) => void, reject, timer });
      sock.write(payload, (err) => {
        if (err && this.pending.delete(id)) {
          clearTimeout(timer);
          reject(new SidecarUnavailableError("Sidecar write failed"));
        }
      });
    });
  }
}
