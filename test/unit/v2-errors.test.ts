import { afterEach, describe, expect, it } from "vitest";
import { ImapAuthError, ImapConnectError, ImapTimeoutError } from "../../server/core/imap/client.js";
import { ToolError, describeCause, errorPayload, errorResult, normalizeError } from "../../server/core/mcp/errors.js";
import { runWithAudit } from "../../server/core/audit/context.js";
import { CredentialDecryptError } from "../../server/core/imap/credentialError.js";
import { PolicyError } from "../../server/core/types.js";
import {
  RPC_AUTH, RPC_STALE_REFERENCE, RPC_TIMEOUT, RPC_UPSTREAM, SidecarRpcError, SidecarTimeoutError, SidecarUnavailableError,
} from "../../server/core/sidecar/errors.js";
import { log, redact, redactString, registerSecret, resetLogSecrets, setLogSink } from "../../server/core/log.js";

const imapErr = (o: Record<string, unknown>) => Object.assign(new Error("Command failed"), o);

describe("error taxonomy (docs/ERRORS.md)", () => {
  it("undecryptable stored credentials => UNAVAILABLE, not retryable, fixed operatorAction, no leak", () => {
    for (const mutating of [false, true]) {
      const t = normalizeError(new CredentialDecryptError(), mutating);
      expect(t.code).toBe("UNAVAILABLE");
      expect(t.retryable).toBe(false);
      expect(t.operatorAction).toBe("The server cannot decrypt stored mailbox credentials; check ENCRYPTION_KEY / key file (see docs/RECOVERY.md).");
      expect(JSON.stringify(errorPayload(t, "r1"))).not.toMatch(/key [0-9a-f]{8}|GCM|AAD/i);
    }
  });

  it("a local SQLite failure is UNAVAILABLE, never a mail-server PROTOCOL_ERROR (even if the text says 'malformed')", () => {
    const e = Object.assign(new Error("database disk image is malformed"), { name: "SqliteError", code: "SQLITE_CORRUPT" });
    for (const mutating of [false, true]) expect(normalizeError(e, mutating).code).toBe("UNAVAILABLE");
  });

  it("auth failures => AUTH_FAILED with operatorAction, not retryable", () => {
    for (const e of [
      new ImapAuthError(), new ImapAuthError("x", true),
      imapErr({ authenticationFailed: true, serverResponseCode: "AUTHENTICATIONFAILED" }),
      new SidecarRpcError(RPC_UPSTREAM, "upstream authentication failed", "AUTH_FAILED"),
    ]) {
      const t = normalizeError(e);
      expect(t.code).toBe("AUTH_FAILED");
      expect(t.retryable).toBe(false);
      expect(t.operatorAction).toMatch(/password|Retry/);
    }
  });

  it("NO [OVERQUOTA] / [LIMIT] => QUOTA_EXCEEDED, also for writes (definite rejection, not UNKNOWN_OUTCOME)", () => {
    for (const mutating of [false, true]) {
      expect(normalizeError(imapErr({ serverResponseCode: "OVERQUOTA", responseStatus: "NO" }), mutating).code).toBe("QUOTA_EXCEEDED");
      expect(normalizeError(imapErr({ responseText: "[LIMIT] too many" , responseStatus: "NO" }), mutating).code).toBe("QUOTA_EXCEEDED");
    }
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "upstream error: NO [OVERQUOTA] mailbox full", "QUOTA_EXCEEDED")).code).toBe("QUOTA_EXCEEDED");
  });

  it("[UNAVAILABLE] on select => FOLDER_UNAVAILABLE, nonexistent => NOT_FOUND", () => {
    expect(normalizeError(imapErr({ serverResponseCode: "UNAVAILABLE", responseStatus: "NO", command: "SELECT" })).code).toBe("FOLDER_UNAVAILABLE");
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "upstream error: NO [UNAVAILABLE] try later", "FOLDER_UNAVAILABLE")).code).toBe("FOLDER_UNAVAILABLE");
    expect(normalizeError(imapErr({ mailboxMissing: true })).code).toBe("NOT_FOUND");
    expect(normalizeError(imapErr({ serverResponseCode: "NONEXISTENT" })).code).toBe("NOT_FOUND");
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "upstream error: no such mailbox", "NOT_FOUND")).code).toBe("NOT_FOUND");
  });

  it("malformed replies => PROTOCOL_ERROR for reads, UNKNOWN_OUTCOME for writes", () => {
    const e = Object.assign(new SyntaxError("Unexpected token in server response"), {});
    expect(normalizeError(e).code).toBe("PROTOCOL_ERROR");
    expect(normalizeError(e).retryable).toBe(false);
    expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, "upstream error: malformed response", "PROTOCOL_ERROR")).code).toBe("PROTOCOL_ERROR");
    expect(normalizeError(e, true).code).toBe("UNKNOWN_OUTCOME");
  });

  it("timeouts: TIMEOUT retryable on reads; UNKNOWN_OUTCOME and never retryable on writes", () => {
    for (const e of [new ImapTimeoutError(), new SidecarTimeoutError("search"), new SidecarRpcError(RPC_TIMEOUT, "request timed out")]) {
      const r = normalizeError(e);
      expect(r.code).toBe("TIMEOUT");
      expect(r.retryable).toBe(true);
    }
    const w = normalizeError(new ImapTimeoutError(), true);
    expect(w.code).toBe("UNKNOWN_OUTCOME");
    expect(w.retryable).toBe(false);
  });

  it("our own subsystem down => UNAVAILABLE; unreachable mailbox => UPSTREAM_ERROR (retryable on reads)", () => {
    expect(normalizeError(new SidecarUnavailableError()).code).toBe("UNAVAILABLE");
    expect(normalizeError(new SidecarRpcError(RPC_AUTH, "unauthorized")).code).toBe("UNAVAILABLE");
    const u = normalizeError(new ImapConnectError("x", new Error("ECONNREFUSED")));
    expect(u.code).toBe("UPSTREAM_ERROR");
    expect(u.retryable).toBe(true);
    expect(normalizeError(new ImapConnectError("x"), true).retryable).toBe(false);
    expect(normalizeError(new Error("???")).code).toBe("UPSTREAM_ERROR");
  });

  it("describeCause gives the operator the raw reason for the log, bounded and single-line; the client message stays generic", () => {
    const e = new SidecarRpcError(RPC_UPSTREAM, "upstream error: LIST failed:\n  NO [SERVERBUG] boom");
    expect(normalizeError(e).message).toBe("Mailbox operation failed");
    expect(describeCause(e)).toBe("SidecarRpcError rpc=-32020: upstream error: LIST failed: NO [SERVERBUG] boom");
    expect(describeCause(new TypeError("x is undefined"))).toBe("TypeError: x is undefined");
    expect(describeCause(new Error("a".repeat(1000)))!.length).toBeLessThan(330);
    expect(describeCause(new ToolError("UPSTREAM_ERROR", "x"))).toBeUndefined();
  });

  it("existing mappings are unchanged", () => {
    expect(normalizeError(new PolicyError()).code).toBe("FORBIDDEN");
    expect(normalizeError(new SidecarRpcError(RPC_STALE_REFERENCE, "stale")).code).toBe("STALE_REFERENCE");
    expect(normalizeError(new Error("boom"), true).code).toBe("UNKNOWN_OUTCOME");
  });

  it("payload shape: {code,message,requestId,retryable,operatorAction?}; no hosts or server text leak", () => {
    const t = normalizeError(new SidecarRpcError(RPC_UPSTREAM, "upstream error: imap.secret-host.example said NO [OVERQUOTA] for bob", "QUOTA_EXCEEDED"));
    const p = errorPayload(t, "req-12345678");
    expect(Object.keys(p).sort()).toEqual(["code", "message", "operatorAction", "requestId", "retryable"]);
    expect(JSON.stringify(p)).not.toMatch(/secret-host|bob/);
    const r = errorResult(new ToolError("NOT_FOUND", "Folder not found"), "req-12345678");
    expect(JSON.parse(r.content[0].text)).toEqual({ code: "NOT_FOUND", message: "Folder not found", requestId: "req-12345678", retryable: false });
  });

  it("requestId defaults to the audit scope's request id", async () => {
    const out = await runWithAudit({ requestId: "abcd-1234-req", note: {} }, async () => errorResult(new ToolError("INVALID_INPUT", "bad")));
    expect(JSON.parse(out.content[0].text).requestId).toBe("abcd-1234-req");
  });

  it("only TIMEOUT/UPSTREAM_ERROR/UNAVAILABLE can be retryable", () => {
    for (const c of ["FORBIDDEN", "NOT_FOUND", "STALE_REFERENCE", "INVALID_INPUT", "UNSUPPORTED", "UNKNOWN_OUTCOME", "AUTH_FAILED", "QUOTA_EXCEEDED", "FOLDER_UNAVAILABLE", "PROTOCOL_ERROR"] as const) {
      expect(new ToolError(c, "x").retryable).toBe(false);
    }
    for (const c of ["TIMEOUT", "UPSTREAM_ERROR", "UNAVAILABLE"] as const) expect(new ToolError(c, "x").retryable).toBe(true);
  });
});

describe("log redaction", () => {
  const lines: string[] = [];
  const saved = { ...process.env };
  afterEach(() => { setLogSink(null); resetLogSecrets(); process.env = { ...saved }; lines.length = 0; });

  it("emits one JSON object per line with ts/level/msg", () => {
    setLogSink((l) => lines.push(l));
    log.info("hello", { mailboxId: "m1" });
    const o = JSON.parse(lines[0]);
    expect(o).toMatchObject({ level: "info", msg: "hello", mailboxId: "m1" });
    expect(new Date(o.ts).toISOString()).toBe(o.ts);
  });

  it("redacts secret keys, bearer tokens, key=value credentials and the configured master key / SESSION_SECRET", () => {
    const key = "a".repeat(10) + "0123456789abcdef".repeat(3) + "ff";
    process.env.ENCRYPTION_KEY = key;
    process.env.SESSION_SECRET = "session-secret-value-1234567890abcdef";
    setLogSink((l) => lines.push(l));
    log.error("failed with Authorization: Bearer abc.def-ghijkl and password=hunter2hunter2", {
      password: "p4ss", accessToken: "tok123456", nested: { client_secret: "cs" }, note: `contains ${key} and ${process.env.SESSION_SECRET}`,
      err: new Error(`boom ${key}`), tokenId: "keep-me",
    });
    const out = lines.join("\n");
    for (const s of ["hunter2", "p4ss", "tok123456", "abc.def-ghijkl", key, "session-secret-value", '"cs"']) expect(out).not.toContain(s);
    expect(out).toContain("[REDACTED]");
    expect(out).toContain("keep-me");
  });

  it("respects LOG_LEVEL and registerSecret; redact() handles cycles", () => {
    process.env.LOG_LEVEL = "warn";
    setLogSink((l) => lines.push(l));
    log.info("dropped");
    expect(lines).toHaveLength(0);
    registerSecret("runtime-secret-xyz");
    expect(redactString("x runtime-secret-xyz y")).toBe("x [REDACTED] y");
    const a: Record<string, unknown> = { n: 1 }; a.self = a;
    expect(() => redact(a)).not.toThrow();
  });
});

describe("sidecar login refusal messages", () => {
  const msgs = [
    "mail server refused the login; will retry later",
    "mail server refused the login; will retry later (server code: AUTHENTICATIONFAILED)",
    "mail server refused the login; will retry later (server code: AUTHORIZATIONFAILED)",
    "mail server refused the login; will retry later (server code: EXPIRED)",
    "mail server refused the login; will retry later (server code: PRIVACYREQUIRED)",
    "mail server refused the login; will retry later (server code: CONTACTADMIN)",
    "login paused after a recent refusal by the mail server; will retry later",
  ];
  it("never maps to AUTH_FAILED (only the sidecar's own latch message does)", () => {
    for (const m of msgs) {
      expect(normalizeError(new SidecarRpcError(RPC_UPSTREAM, m)).code, m).toBe("UPSTREAM_ERROR");
    }
  });
});
