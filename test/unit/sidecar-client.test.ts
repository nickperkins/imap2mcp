import net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SidecarClient } from "../../server/core/sidecar/client.js";
import { SidecarRpcError, SidecarTimeoutError, SidecarUnavailableError } from "../../server/core/sidecar/errors.js";

let dir: string;
let sockPath: string;
let server: net.Server;
let conns: net.Socket[];
let onLine: (c: net.Socket, req: any) => void;

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "sc-"));
  sockPath = join(dir, "s.sock");
  conns = [];
  onLine = () => {};
  server = net.createServer((c) => {
    conns.push(c);
    c.on("error", () => {});
    let buf = "";
    c.on("data", (d) => {
      buf += d.toString();
      let i;
      while ((i = buf.indexOf("\n")) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l) onLine(c, JSON.parse(l)); }
    });
  });
  await new Promise<void>((r) => server.listen(sockPath, r));
});
afterEach(async () => {
  conns.forEach((c) => c.destroy());
  await new Promise((r) => server.close(r));
  rmSync(dir, { recursive: true, force: true });
});

const reply = (c: net.Socket, id: number, result: unknown) => c.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");

describe("SidecarClient framing", () => {
  it("sends newline-delimited JSON-RPC 2.0 with auth, and callers cannot override auth", async () => {
    const seen: any[] = [];
    onLine = (c, req) => { seen.push(req); reply(c, req.id, { ok: true }); };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "s3cret" });
    await cl.call("open", { mailboxId: "m", auth: "evil" });
    expect(seen[0]).toMatchObject({ jsonrpc: "2.0", method: "open", params: { mailboxId: "m", auth: "s3cret" } });
    expect(typeof seen[0].id).toBe("number");
    cl.close();
  });

  it("handles responses split across chunks, several per chunk, and out of order", async () => {
    const reqs: any[] = [];
    onLine = (c, req) => {
      reqs.push(req);
      if (reqs.length < 3) return;
      const [a, b, d] = reqs;
      const m = (r: any) => JSON.stringify({ jsonrpc: "2.0", id: r.id, result: r.params.n }) + "\n";
      // d and b in one chunk, then a split in the middle
      c.write(m(d) + m(b));
      const half = m(a);
      c.write(half.slice(0, 7));
      setTimeout(() => c.write(half.slice(7)), 20);
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x" });
    const out = await Promise.all([1, 2, 3].map((n) => cl.call("echo", { n })));
    expect(out).toEqual([1, 2, 3]);
    cl.close();
  });

  it("maps JSON-RPC errors to SidecarRpcError with the code", async () => {
    onLine = (c, req) => c.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, error: { code: -32010, message: "stale" } }) + "\n");
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x" });
    await expect(cl.call("fetchHeaders")).rejects.toMatchObject({ name: "SidecarRpcError", code: -32010 });
    cl.close();
  });

  it("times out and ignores the late response", async () => {
    let held: { c: net.Socket; id: number } | undefined;
    onLine = (c, req) => { if (req.method === "slow") held = { c, id: req.id }; else reply(c, req.id, "fine"); };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x" });
    await expect(cl.call("slow", {}, 80)).rejects.toBeInstanceOf(SidecarTimeoutError);
    reply(held!.c, held!.id, "late");
    await expect(cl.call("fast")).resolves.toBe("fine");
    cl.close();
  });

  it("fails in-flight calls when the connection drops and reconnects afterwards", async () => {
    onLine = (c, req) => { if (req.method === "die") c.destroy(); else reply(c, req.id, "ok"); };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x" });
    await expect(cl.call("die")).rejects.toBeInstanceOf(SidecarUnavailableError);
    await expect(cl.call("again")).resolves.toBe("ok");
    cl.close();
  });

  it("reports unavailable when nothing listens", async () => {
    const cl = new SidecarClient({ socketPath: join(dir, "nope.sock"), secret: "x" });
    await expect(cl.call("ping")).rejects.toBeInstanceOf(SidecarUnavailableError);
    cl.close();
  });
});

describe("SidecarClient line splitting", () => {
  const line = (id: number, result: unknown) => Buffer.from(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");

  it("parses a large response delivered in many small chunks", async () => {
    const big = "<&>é".repeat(50_000);
    onLine = async (c, req) => {
      const bytes = line(req.id, big);
      for (let o = 0; o < bytes.length; o += 1000) {
        c.write(bytes.subarray(o, o + 1000));
        if ((o / 1000) % 50 === 0) await new Promise((r) => setImmediate(r));
      }
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x" });
    await expect(cl.call("big")).resolves.toBe(big);
    cl.close();
  });

  it("does not decode a multi-byte character split across chunks", async () => {
    onLine = async (c, req) => {
      const bytes = line(req.id, "naïve €uro 🙂");
      for (let o = 0; o < bytes.length; o++) { c.write(bytes.subarray(o, o + 1)); await new Promise((r) => setImmediate(r)); }
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x" });
    await expect(cl.call("accents")).resolves.toBe("naïve €uro 🙂");
    cl.close();
  });

  it("parses several lines in one chunk and a line split across chunk boundaries", async () => {
    const reqs: any[] = [];
    onLine = async (c, req) => {
      reqs.push(req);
      if (reqs.length < 3) return;
      const [a, b, d] = reqs;
      // end of a's line is attached to b and d: [a-head][a-tail b d-head][d-tail]
      const al = line(a.id, "A"), bl = line(b.id, "B"), dl = line(d.id, "D");
      c.write(al.subarray(0, 10));
      await new Promise((r) => setTimeout(r, 10));
      c.write(Buffer.concat([al.subarray(10), bl, dl.subarray(0, 5)]));
      await new Promise((r) => setTimeout(r, 10));
      c.write(dl.subarray(5));
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x" });
    await expect(Promise.all([1, 2, 3].map((n) => cl.call("echo", { n })))).resolves.toEqual(["A", "B", "D"]);
    cl.close();
  });

  it("fails only the oversized request when its id can be read, and keeps the connection", async () => {
    const reqs: any[] = [];
    onLine = (c, req) => {
      reqs.push(req);
      if (reqs.length < 2) return;
      const [huge, small] = reqs;
      c.write(line(huge.id, "x".repeat(10_000)).subarray(0, 4000)); // oversized line starts...
      setTimeout(() => {
        c.write(Buffer.from("x".repeat(7000) + "\n")); // ...and ends
        reply(c, small.id, "fine");
      }, 20);
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x", maxLineBytes: 2048 });
    const [a, b] = await Promise.allSettled([cl.call("huge"), cl.call("small")]);
    expect(a.status).toBe("rejected");
    expect((a as PromiseRejectedResult).reason).toMatchObject({ name: "SidecarRpcError", code: -32040 });
    expect(b).toMatchObject({ status: "fulfilled", value: "fine" });
    expect(conns).toHaveLength(1);
    onLine = (c, req) => reply(c, req.id, "again");
    await expect(cl.call("next")).resolves.toBe("again");
    expect(conns).toHaveLength(1);
    cl.close();
  });

  it("drops the connection and fails all pending calls when an oversized line has no readable id", async () => {
    const reqs: any[] = [];
    onLine = (c, req) => {
      reqs.push(req);
      if (reqs.length === 2) c.write("y".repeat(5000));
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "x", maxLineBytes: 2048 });
    const results = await Promise.allSettled([cl.call("a"), cl.call("b")]);
    for (const r of results) {
      expect(r.status).toBe("rejected");
      expect((r as PromiseRejectedResult).reason).toBeInstanceOf(SidecarUnavailableError);
    }
    cl.close();
  });
});

describe("SidecarClient authentication failure", () => {
  it("carries the structured error kind from data.kind and ignores unknown kinds", async () => {
    onLine = (c, req) => {
      const kind = req.method === "a" ? "NOT_FOUND" : "not-a-kind";
      c.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, error: { code: -32020, message: "x", data: { kind } } }) + "\n");
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "<redacted>" });
    await expect(cl.call("a")).rejects.toMatchObject({ code: -32020, kind: "NOT_FOUND" });
    await expect(cl.call("b")).rejects.toMatchObject({ code: -32020, kind: undefined });
    cl.close();
  });

  it("surfaces -32001, drops the connection, and does not leak the secret in the error", async () => {
    onLine = (c, req) => {
      if (req.params.auth !== "right") {
        c.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, error: { code: -32001, message: "unauthorized" } }) + "\n");
        c.end();
      } else reply(c, req.id, "ok");
    };
    const cl = new SidecarClient({ socketPath: sockPath, secret: "wrong-secret-value" });
    const err = await cl.call("ping").catch((e) => e);
    expect(err).toBeInstanceOf(SidecarRpcError);
    expect(err.code).toBe(-32001);
    expect(String(err.message)).not.toContain("wrong-secret-value");
    cl.setSecret("right");
    await expect(cl.call("ping")).resolves.toBe("ok");
    cl.close();
  });
});
