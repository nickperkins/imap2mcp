/**
 * Editing or deleting a mailbox: the stored password must not follow the admin to a new target, and nothing (sidecar
 * session, relay dial, pooled Node connection, in-flight connect) may keep using the old credentials.
 */
import { mkdtempSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MailboxInput } from "../../server/core/imap/mailboxes.js";
import type { SidecarService } from "../../server/core/sidecar/service.js";

interface FakeImapClient { opts: { auth: { pass: string } }; usable: boolean; closed: boolean }
const h = vi.hoisted(() => ({
  gate: null as Promise<void> | null,
  clients: [] as unknown[],
  resolveHost: async (_host: string): Promise<string[]> => ["203.0.113.9"],
}));
vi.mock("imapflow", () => ({
  ImapFlow: class {
    usable = false;
    closed = false;
    private handlers: Record<string, () => void> = {};
    constructor(public opts: unknown) { h.clients.push(this); }
    on(event: string, fn: () => void) { this.handlers[event] = fn; return this; }
    async connect() { await h.gate; this.usable = true; }
    close() { this.closed = true; this.usable = false; this.handlers.close?.(); }
    async logout() { this.close(); }
  },
}));
vi.mock("../../server/core/imap/ssrf.js", () => ({ assertHostAllowed: (host: string) => h.resolveHost(host) }));

const clients = () => h.clients as FakeImapClient[];
const dataDir = mkdtempSync(join(tmpdir(), "mbx-cred-"));
const events: string[] = [];

let mb: typeof import("../../server/core/imap/mailboxes.js");
let client: typeof import("../../server/core/imap/client.js");
let sidecar: typeof import("../../server/core/sidecar/index.js");
let db: typeof import("../../server/core/db/database.js");

/** Records what the mailbox looked like when the sidecar was closed around the change. */
const fakeSidecar = {
  async reconfigureMailbox(id: string, apply: () => void) {
    events.push(`close(host=${mb.getMailbox(id)?.imap_host})`);
    apply();
    events.push(`close(host=${mb.getMailbox(id)?.imap_host})`);
  },
  async closeMailbox(id: string) { events.push(`closeMailbox(row=${mb.getMailbox(id) ? "present" : "gone"})`); },
} as unknown as SidecarService;

beforeAll(async () => {
  Object.assign(process.env, {
    DATA_DIR: dataDir, BASE_URL: "http://localhost:3000", SESSION_SECRET: randomBytes(32).toString("hex"),
    ENCRYPTION_KEY: randomBytes(32).toString("hex"), REGISTRATION_MODE: "admin",
  });
  delete process.env.SIDECAR_DISABLED;
  const { validateStartup } = await import("../../server/core/config.js");
  validateStartup();
  mb = await import("../../server/core/imap/mailboxes.js");
  client = await import("../../server/core/imap/client.js");
  sidecar = await import("../../server/core/sidecar/index.js");
  db = await import("../../server/core/db/database.js");
});
afterAll(() => {
  sidecar.setSidecarForTests(null);
  db.closeDb();
});
beforeEach(() => {
  events.length = 0;
  h.gate = null;
  h.clients.length = 0;
  h.resolveHost = async () => ["203.0.113.9"];
  client.resetBackoffForTests();
  sidecar.setSidecarForTests(fakeSidecar);
});

const make = (o: Partial<MailboxInput> = {}) =>
  mb.createMailbox({ label: "Work", host: "imap.example.test", port: 993, username: "alice", password: "old-pw", ...o });
/** The edit form's body for an unchanged mailbox (no password). */
const target = () => ({ label: "Work", host: "imap.example.test", port: 993, username: "alice" });
const row = (id: string) => db.getDb().prepare("SELECT label, imap_host, imap_port, imap_username, imap_password_enc, drafts_folder FROM mailboxes WHERE id = ?").get(id);

describe("updateMailbox", () => {
  it("refuses a new host, port or username without a password and leaves the row and the sidecar alone", async () => {
    const m = make();
    mb.setDraftsFolder(m.id, "Drafts");
    const before = row(m.id);
    for (const change of [{ host: "imap.attacker.example" }, { port: 143 }, { username: "bob" }]) {
      await expect(mb.updateMailbox(m.id, { ...target(), ...change }), JSON.stringify(change)).rejects.toThrow(mb.PASSWORD_REQUIRED_FOR_TARGET_CHANGE);
      await expect(mb.updateMailbox(m.id, { ...target(), ...change, password: "" })).rejects.toBeInstanceOf(mb.MailboxInputError);
    }
    expect(row(m.id)).toEqual(before);
    expect(events).toEqual([]);
  });

  it("a label-only edit and a host-case edit change nothing in the sidecar and keep the stored host and Drafts folder", async () => {
    const m = make();
    mb.setDraftsFolder(m.id, "Drafts");
    expect(await mb.updateMailbox(m.id, { ...target(), label: "Renamed" })).toBe(true);
    expect(await mb.updateMailbox(m.id, { ...target(), label: "Renamed", host: " IMAP.Example.TEST " })).toBe(true);
    expect(mb.getMailbox(m.id)).toMatchObject({ label: "Renamed", imap_host: "imap.example.test", drafts_folder: "Drafts" });
    expect(events).toEqual([]);
  });

  it("a new password alone closes the sidecar mailbox around the change; the password is replaced", async () => {
    const m = make();
    const before = row(m.id) as { imap_password_enc: string };
    expect(await mb.updateMailbox(m.id, { ...target(), password: "new-pw" })).toBe(true);
    expect(events).toEqual(["close(host=imap.example.test)", "close(host=imap.example.test)"]);
    expect((row(m.id) as { imap_password_enc: string }).imap_password_enc).not.toBe(before.imap_password_enc);
    expect(mb.getMailboxCredentials(m.id).password).toBe("new-pw");
  });

  it("a new target with its password changes the row between the two closes and resets the Drafts folder", async () => {
    const m = make();
    mb.setDraftsFolder(m.id, "Drafts");
    expect(await mb.updateMailbox(m.id, { ...target(), host: "imap2.example.test", port: 143, password: "new-pw" })).toBe(true);
    expect(events).toEqual(["close(host=imap.example.test)", "close(host=imap2.example.test)"]);
    expect(mb.getMailbox(m.id)).toMatchObject({ imap_host: "imap2.example.test", imap_port: 143, drafts_folder: null });
    expect(mb.getMailboxCredentials(m.id)).toMatchObject({ host: "imap2.example.test", port: 143, password: "new-pw" });
  });

  it("an unknown mailbox is not found (no password demanded, nothing closed)", async () => {
    expect(await mb.updateMailbox("missing", { ...target(), host: "elsewhere.example" })).toBe(false);
    expect(events).toEqual([]);
  });
});

describe("deleteMailbox", () => {
  it("closes the mailbox in the sidecar after the row is gone; an unknown id closes nothing", async () => {
    const m = make();
    expect(await mb.deleteMailbox(m.id)).toBe(true);
    expect(events).toEqual(["closeMailbox(row=gone)"]);
    events.length = 0;
    expect(await mb.deleteMailbox(m.id)).toBe(false);
    expect(events).toEqual([]);
  });

  it("forgets the Node-side latch and backoff of the deleted mailbox", async () => {
    const m = make();
    client.markMailboxAuthFailed(m.id);
    expect(client.isMailboxAuthFailed(m.id)).toBe(true);
    await mb.deleteMailbox(m.id);
    expect(client.isMailboxAuthFailed(m.id)).toBe(false);
  });
});

describe("Node IMAP pool", () => {
  it("closes the pooled connection on a credential edit (without growing the backoff) and the next call logs in with the new password", async () => {
    const m = make();
    await client.withImap(m.id, async () => 1);
    await client.withImap(m.id, async () => 2);
    expect(clients()).toHaveLength(1); // pooled
    expect(clients()[0].opts.auth.pass).toBe("old-pw");

    await mb.updateMailbox(m.id, { ...target(), password: "new-pw" });
    expect(clients()[0].closed).toBe(true);
    expect(client.getBackoffState(m.id).failures, "an intentional close is not a flap").toBe(0);

    await client.withImap(m.id, async () => 3);
    expect(clients()).toHaveLength(2);
    expect(clients()[1].opts.auth.pass).toBe("new-pw");
  });

  it("closes the pooled connection when the mailbox is deleted", async () => {
    const m = make();
    await client.withImap(m.id, async () => 1);
    await mb.deleteMailbox(m.id);
    expect(clients()[0].closed).toBe(true);
  });

  it("discards a connect that was in flight during the edit: it is closed, fails, and a later call connects afresh", async () => {
    const m = make();
    const connecting = Promise.withResolvers<void>();
    h.gate = connecting.promise;
    const inflight = client.withImap(m.id, async () => "stale");
    await vi.waitFor(() => expect(clients()).toHaveLength(1));
    await mb.updateMailbox(m.id, { ...target(), password: "new-pw" });
    connecting.resolve();
    await expect(inflight).rejects.toBeInstanceOf(client.ImapConnectError);
    expect(clients()[0].closed).toBe(true);
    expect(client.getAuthStrikes(m.id)).toBe(0);

    h.gate = null;
    await expect(client.withImap(m.id, async () => "fresh")).resolves.toBe("fresh");
    expect(clients()[1].opts.auth.pass).toBe("new-pw");
  });
});

describe("SidecarService.reconfigureMailbox", () => {
  let s: SidecarService;
  const calls: string[] = [];
  const replies: string[] = [];
  let gate: Promise<void> | null = null;
  const relaySock = join(dataDir, "r.sock");

  /** What the TLS relay answers a sidecar dial for the mailbox right now. */
  const probe = (mailboxId: string) => {
    const { promise, resolve } = Promise.withResolvers<string>();
    let buf = "";
    const c = net.connect(relaySock, () => c.write(JSON.stringify({ auth: "secret", mailboxId }) + "\n"));
    c.on("data", (d) => { buf += d; });
    c.on("close", () => resolve(buf.trim()));
    c.on("error", () => resolve(buf.trim()));
    return promise;
  };

  beforeAll(async () => {
    const { SidecarService: Service } = await import("../../server/core/sidecar/service.js");
    s = new Service({
      bin: "unused", socketPath: join(dataDir, "s.sock"), tlsRelaySocket: relaySock, log: () => {},
      openParams: async (mailboxId) => ({ mailboxId, host: "h", ip: "203.0.113.9", port: 993, servername: "h", user: "u", pass: "p" }),
    });
    s.supervisor.state = "ready";
    s.supervisor.generation = 1;
    s.supervisor.currentSecret = () => "secret";
    (s.supervisor.client as unknown as { call: unknown }).call = vi.fn(async (method: string, p: { mailboxId?: string }) => {
      calls.push(method);
      if (method === "open") await gate;
      if (method === "close") replies.push(await probe(p.mailboxId!));
      return { ok: true };
    });
    await (s as unknown as { relay: { start(): Promise<void> } }).relay.start();
  });
  afterAll(async () => { await (s as unknown as { relay: { stop(): Promise<void> } }).relay.stop(); });
  beforeEach(() => { calls.length = 0; replies.length = 0; gate = null; });

  it("closes before and after the change, and the relay refuses the mailbox's dials until it is done", async () => {
    const m = make({ host: "imap.example.test" });
    h.resolveHost = async () => { throw Object.assign(new Error("blocked"), { code: "HOST_NOT_ALLOWED" }); };
    expect(await probe(m.id), "normal dial reaches the target check").toBe("ERR host not allowed");

    await s.reconfigureMailbox(m.id, () => { calls.push("apply"); });
    expect(calls).toEqual(["close", "apply", "close"]);
    expect(replies, "no dial may reach a target while the credentials are being replaced").toEqual(["ERR unknown mailbox", "ERR unknown mailbox"]);
    expect(await probe(m.id), "the relay serves the mailbox again afterwards").toBe("ERR host not allowed");
  });

  it("releases the relay and forgets the session even when the change throws", async () => {
    const m = make();
    h.resolveHost = async () => { throw Object.assign(new Error("blocked"), { code: "HOST_NOT_ALLOWED" }); };
    await expect(s.reconfigureMailbox(m.id, () => { throw new Error("db down"); })).rejects.toThrow("db down");
    expect(calls).toEqual(["close"]);
    expect(await probe(m.id)).toBe("ERR host not allowed");
  });

  it("closeMailbox waits for an open already in flight, so the close removes what that open created", async () => {
    const opening = Promise.withResolvers<void>();
    gate = opening.promise;
    const call = s.callMailbox("in-flight", "list");
    await vi.waitFor(() => expect(calls).toContain("open"));
    const closing = s.closeMailbox("in-flight");
    await new Promise<void>((r) => setImmediate(r)); // let every ready continuation run
    expect(calls, "no close while the open is pending").not.toContain("close");
    opening.resolve();
    await Promise.all([call, closing]);
    expect(calls.indexOf("close")).toBeGreaterThan(calls.indexOf("open"));
    expect(s.trackedMailboxIds()).not.toContain("in-flight");
  });
});
