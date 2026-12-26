import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let db: Database.Database;
vi.mock("../../server/core/db/database.js", () => ({ getDb: () => db }));

const { ImapConnectError, isMailboxAuthFailed, resetBackoffForTests } = await import("../../server/core/imap/client.js");
const { classifyUpstream, isDefiniteRejection, normalizeError } = await import("../../server/core/mcp/errors.js");
const { readOp } = await import("../../server/core/mcp/reliability.js");
const { RPC_UPSTREAM, SidecarRpcError } = await import("../../server/core/sidecar/errors.js");

const imapErr = (o: Record<string, unknown>) => Object.assign(new Error("Command failed"), o);

// What a server answers to `SELECT "<folder>"` when the client chose the folder name: the name is echoed in the text.
const HOSTILE_NAMES = ["login failed", "authentication failed", "invalid credentials", "[AUTH] x", "[AUTHENTICATIONFAILED]", "over quota"];

beforeEach(() => {
  process.env.LOG_LEVEL = "error";
  db = new Database(":memory:");
  db.exec("CREATE TABLE mailboxes (id TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'unknown', last_error_code TEXT, last_ok_at TEXT, next_retry_at TEXT)");
  db.prepare("INSERT INTO mailboxes (id) VALUES ('mb')").run();
  resetBackoffForTests();
});
afterEach(() => { db.close(); resetBackoffForTests(); });

describe("sidecar errors are classified by structured kind, never by the server's text", () => {
  it("NOT_FOUND kind with 'login failed' / '[AUTH]' text is NOT_FOUND, not AUTH_FAILED", () => {
    for (const name of HOSTILE_NAMES) {
      const e = new SidecarRpcError(RPC_UPSTREAM, `upstream error: imap: NO [NONEXISTENT] Mailbox doesn't exist: ${name}`, "NOT_FOUND");
      const t = normalizeError(e);
      expect(t.code, name).toBe("NOT_FOUND");
      expect(t.operatorAction).toBeUndefined();
    }
  });

  it("text alone decides nothing: no kind => generic UPSTREAM_ERROR", () => {
    for (const m of ["upstream authentication failed", "upstream error: NO [AUTHENTICATIONFAILED] login failed", "upstream error: NO [OVERQUOTA] full", "upstream error: no such mailbox"]) {
      const t = normalizeError(new SidecarRpcError(RPC_UPSTREAM, m));
      expect(t.code, m).toBe("UPSTREAM_ERROR");
      expect(t.retryable).toBe(true);
    }
  });

  it("a structured AUTH_FAILED kind is AUTH_FAILED; LOGIN_REFUSED is not", () => {
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "anything", "AUTH_FAILED")).code).toBe("AUTH_FAILED");
    const refused = normalizeError(new SidecarRpcError(RPC_UPSTREAM, "mail server refused the login; will retry later", "LOGIN_REFUSED"));
    expect(refused.code).toBe("UPSTREAM_ERROR");
  });

  it("maps every other kind", () => {
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "x", "QUOTA_EXCEEDED")).code).toBe("QUOTA_EXCEEDED");
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "x", "FOLDER_UNAVAILABLE")).code).toBe("FOLDER_UNAVAILABLE");
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "x", "PROTOCOL_ERROR")).code).toBe("PROTOCOL_ERROR");
  });
});

describe("imapflow errors: AUTH_FAILED only from structured signals", () => {
  it("responseText saying 'authentication failed' with serverResponseCode NONEXISTENT is NOT_FOUND", () => {
    for (const name of HOSTILE_NAMES) {
      const e = imapErr({ responseStatus: "NO", serverResponseCode: "NONEXISTENT", responseText: `Mailbox doesn't exist: ${name}` });
      expect(classifyUpstream(e)?.kind, name).toBe("NOT_FOUND");
      expect(normalizeError(e).code, name).toBe("NOT_FOUND");
    }
  });

  it("free text without any response code never yields AUTH_FAILED", () => {
    for (const name of HOSTILE_NAMES) {
      const e = imapErr({ responseStatus: "NO", responseText: `Mailbox doesn't exist: ${name}` });
      expect(classifyUpstream(e)?.kind ?? null, name).not.toBe("AUTH_FAILED");
      expect(normalizeError(e).code, name).not.toBe("AUTH_FAILED");
    }
    const e = imapErr({ responseStatus: "NO", responseText: "login failed", message: "authentication failed" });
    expect(classifyUpstream(e)).toBeNull();
  });

  it("a response code is authoritative over the text's wording", () => {
    const e = imapErr({ responseStatus: "NO", serverResponseCode: "SERVERBUG", responseText: "mailbox full, nonexistent, quota exceeded" });
    expect(classifyUpstream(e)).toBeNull();
  });

  it("structured auth signals still classify as AUTH_FAILED", () => {
    for (const e of [
      imapErr({ authenticationFailed: true }),
      imapErr({ serverResponseCode: "AUTHENTICATIONFAILED", responseStatus: "NO" }),
      imapErr({ serverResponseCode: "AUTHORIZATIONFAILED", responseStatus: "NO" }),
      imapErr({ serverResponseCode: "AUTHFAILED", responseStatus: "NO" }),
    ]) expect(normalizeError(e).code).toBe("AUTH_FAILED");
  });

  it("a connect failure whose cause only has hostile text is a plain unreachable mailbox", () => {
    const t = normalizeError(new ImapConnectError("x", imapErr({ responseText: "login failed [AUTH]" })));
    expect(t.code).toBe("UPSTREAM_ERROR");
  });

  it("a definite write rejection is still recognised from the status or a response code", () => {
    expect(isDefiniteRejection(imapErr({ serverResponseCode: "OVERQUOTA" }))).toBe(true);
    expect(isDefiniteRejection(imapErr({ responseStatus: "NO", responseText: "login failed" }))).toBe(true);
  });
});

describe("the auth latch", () => {
  it("is not set by a NONEXISTENT reply that echoes 'login failed' (sidecar or imapflow), however often it repeats", async () => {
    const sidecar = new SidecarRpcError(RPC_UPSTREAM, "upstream error: imap: NO [NONEXISTENT] Mailbox doesn't exist: login failed", "NOT_FOUND");
    const flow = imapErr({ responseStatus: "NO", serverResponseCode: "NONEXISTENT", responseText: "Mailbox doesn't exist: login failed" });
    for (const err of [sidecar, flow, sidecar, flow]) {
      const e = await readOp("mb", async () => { throw err; }).catch((x) => x);
      expect(e.code).toBe("NOT_FOUND");
      expect(isMailboxAuthFailed("mb")).toBe(false);
    }
    expect(db.prepare("SELECT status FROM mailboxes WHERE id='mb'").get()).toEqual({ status: "unknown" });
  });

  it("is set by a structured AUTH_FAILED kind and short-circuits later reads", async () => {
    const fn = vi.fn(async () => { throw new SidecarRpcError(RPC_UPSTREAM, "upstream authentication failed", "AUTH_FAILED"); });
    const e = await readOp("mb", fn).catch((x) => x);
    expect(e.code).toBe("AUTH_FAILED");
    expect(isMailboxAuthFailed("mb")).toBe(true);
    expect(db.prepare("SELECT status, last_error_code FROM mailboxes WHERE id='mb'").get()).toEqual({ status: "auth_failed", last_error_code: "AUTH_FAILED" });
    await expect(readOp("mb", fn)).rejects.toMatchObject({ code: "AUTH_FAILED" });
    expect(fn).toHaveBeenCalledTimes(1);
  });

  it("is set by a structured imapflow auth rejection", async () => {
    const e = await readOp("mb", async () => { throw imapErr({ serverResponseCode: "AUTHENTICATIONFAILED", responseStatus: "NO" }); }).catch((x) => x);
    expect(e.code).toBe("AUTH_FAILED");
    expect(isMailboxAuthFailed("mb")).toBe(true);
  });
});
