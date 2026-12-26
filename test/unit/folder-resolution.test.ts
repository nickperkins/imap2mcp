import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "better-sqlite3";

// Real policy + real folder resolution + a fake backend: client-supplied folder names are resolved against the server's
// folder list before policy is evaluated, and policy sees each folder's hierarchy delimiter.
const h = vi.hoisted(() => ({ db: undefined as unknown as Database.Database }));
vi.mock("../../server/core/db/database.js", () => ({ getDb: () => h.db }));

interface FolderRow { path: string; delimiter: string; flags: string[] }
const folder = (path: string, delimiter: string): FolderRow => ({ path, delimiter, flags: [] });
const DOT = ["INBOX", "INBOX.Sub", "Finance", "Finance.Taxes", "Finance.Taxes.2024", "FinanceX", "Secret"].map((p) => folder(p, "."));
const SLASH = ["INBOX", "INBOX/Sub", "Private", "Private/Taxes", "Secret"].map((p) => folder(p, "/"));
const lists: Record<string, FolderRow[]> = { dot: DOT, slash: SLASH, cached: DOT, probe: DOT };

const hdr = (uid: number) => ({ uid, uidValidity: 7, flags: [], subject: `s${uid}`, from: [], to: [], cc: [], date: "2026-01-01", messageId: null, size: 1 });
const backend = {
  listFolders: vi.fn(async (mailbox: string) => lists[mailbox]),
  search: vi.fn(async () => ({ uidValidity: 7, items: [hdr(1)] })),
  searchText: vi.fn(async () => ({ uidValidity: 7, uids: [] })),
  fetchHeaders: vi.fn(async (_m: string, _f: string, _uv: number, uids: number[]) => uids.map(hdr)),
  fetchBody: vi.fn(async () => ({ text: "hello", truncated: false, attachments: [] })),
  fetchRawHeader: vi.fn(async () => ({ raw: "", truncated: false })),
  fetchAttachment: vi.fn(async () => ({ found: false })),
};
vi.mock("../../server/core/mcp/backend.js", () => ({ getBackend: () => backend }));
vi.mock("../../server/core/sidecar/index.js", () => ({ sidecarEnabled: () => false, getSidecar: () => { throw new Error("no"); } }));
const withImap = vi.fn(async () => { throw new Error("the mail server must not be contacted"); });
vi.mock("../../server/core/imap/client.js", async (orig) => ({ ...(await orig<typeof import("../../server/core/imap/client.js")>()), withImap }));

const { readMessageTool, searchMessagesTool, moveMessageTool, setFlagsTool, getAttachmentTool } = await import("../../server/core/mcp/tools.js");
const { PolicyError } = await import("../../server/core/types.js");

const ctx = { tokenId: "t", clientId: "c1", scopes: ["read", "organize"] } as never;
let n = 0;
const rule = (mailbox: string, folderSel: string, op: string, effect: "allow" | "deny") =>
  h.db.prepare("INSERT INTO policy_rules (id, client_id, mailbox_id, folder, operation, effect) VALUES (?,?,?,?,?,?)").run(`r${n++}`, "c1", mailbox, folderSel, op, effect);
const ref = (mailbox: string, f: string) => ({ mailbox, folder: f, uidValidity: 7, uid: 5 });
const read = (mailbox: string, f: string) => readMessageTool(ctx, { ref: ref(mailbox, f) }) as Promise<any>;
const OPS = ["search", "read_headers", "read_body", "move", "flag"];

beforeAll(() => {
  h.db = new Database(":memory:");
  h.db.exec(`CREATE TABLE policy_rules (id TEXT PRIMARY KEY, client_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, folder TEXT NOT NULL,
    operation TEXT NOT NULL, effect TEXT NOT NULL, UNIQUE (client_id, mailbox_id, folder, operation));`);
  for (const mb of Object.keys(lists)) for (const op of OPS) rule(mb, "*", op, "allow");
  // '.'-delimited server (Mail-in-a-Box): selectors are written with '/'
  rule("dot", "INBOX", "read_body", "deny");
  rule("dot", "INBOX.Sub", "read_body", "deny");
  rule("dot", "Finance/*", "read_body", "deny");
  for (const op of OPS) rule("dot", "Secret", op, "deny");
  // '/'-delimited server: behaviour is unchanged
  rule("slash", "Private/*", "read_body", "deny");
  for (const op of OPS) rule("slash", "Secret", op, "deny");
});
beforeEach(() => { vi.clearAllMocks(); });

describe("INBOX is case-insensitive", () => {
  it.each(["INBOX", "inbox", "Inbox", "iNbOx"])("deny INBOX read_body holds for %s", async (name) => {
    const r = await read("dot", name);
    expect(r.subject).toBe("s5"); // headers are still allowed
    expect(r.body).toBeUndefined();
    expect(r.bodyDenied).toBe(true);
    expect(backend.fetchBody).not.toHaveBeenCalled();
    expect(backend.fetchHeaders).toHaveBeenCalledWith("dot", "INBOX", 7, [5]); // the server only ever sees its own spelling
    expect(r.ref.folder).toBe("INBOX");
  });

  it("INBOX.Sub and inbox.Sub (delimiter '.') are the same folder", async () => {
    for (const name of ["INBOX.Sub", "inbox.Sub", "Inbox.Sub"]) {
      const r = await read("dot", name);
      expect(r.bodyDenied, name).toBe(true);
      expect(r.ref.folder).toBe("INBOX.Sub");
    }
    expect(backend.fetchBody).not.toHaveBeenCalled();
  });

  it("only a leading INBOX segment folds: other spellings and a wrong delimiter are unknown folders", async () => {
    for (const name of ["inbox/Sub", "INBOX.sub", "inboxx", "INBOX."]) {
      await expect(read("dot", name), name).rejects.toMatchObject({ code: "NOT_FOUND", message: "Folder not found" });
    }
    expect(backend.fetchHeaders).not.toHaveBeenCalled();
  });

  it("attachments and search go through the same resolution", async () => {
    await expect(getAttachmentTool(ctx, { ref: ref("dot", "inbox"), part: "1" })).rejects.toMatchObject({ code: "NOT_FOUND" });
    expect(backend.fetchAttachment).not.toHaveBeenCalled();
    const s = await searchMessagesTool(ctx, { mailbox: "dot", folder: "inbox" }) as any;
    expect(backend.search).toHaveBeenCalledWith("dot", "INBOX", expect.anything(), expect.anything(), undefined);
    expect(s.messages[0].ref.folder).toBe("INBOX");
  });
});

describe("'/' in a selector stands for the server's delimiter", () => {
  it("deny Finance/* on a '.' server covers Finance.Taxes and Finance.Taxes.2024, not Finance or FinanceX", async () => {
    expect((await read("dot", "Finance.Taxes")).bodyDenied).toBe(true);
    expect((await read("dot", "Finance.Taxes.2024")).bodyDenied).toBe(true);
    expect((await read("dot", "Finance")).body).toBe("hello");
    expect((await read("dot", "FinanceX")).body).toBe("hello");
  });

  it("'/'-delimited servers behave as before", async () => {
    expect((await read("slash", "Private/Taxes")).bodyDenied).toBe(true);
    expect((await read("slash", "Private")).body).toBe("hello");
    expect((await read("slash", "inbox/Sub")).body).toBe("hello"); // INBOX/Sub on this server
    expect(backend.fetchHeaders).toHaveBeenLastCalledWith("slash", "INBOX/Sub", 7, [5]);
  });
});

describe("unknown folders answer like denied ones and never reach the mail server", () => {
  it("read_message / search / get_attachment: the same NOT_FOUND as a denied folder", async () => {
    const denied = await read("dot", "Secret").catch((e) => e);
    const unknown = await read("dot", "NoSuchFolder").catch((e) => e);
    expect(denied.code).toBe("NOT_FOUND");
    expect(unknown.code).toBe(denied.code);
    expect(unknown.message).toBe(denied.message);
    const s = await searchMessagesTool(ctx, { mailbox: "dot", folder: "NoSuchFolder" }).catch((e) => e);
    expect(s).toMatchObject({ code: "NOT_FOUND", message: denied.message });
    const a = await getAttachmentTool(ctx, { ref: ref("dot", "NoSuchFolder"), part: "1" }).catch((e) => e);
    expect(a).toMatchObject({ code: "NOT_FOUND", message: denied.message });
    for (const fn of [backend.search, backend.searchText, backend.fetchHeaders, backend.fetchBody, backend.fetchRawHeader, backend.fetchAttachment]) {
      expect(fn).not.toHaveBeenCalled();
    }
    expect(withImap).not.toHaveBeenCalled();
  });

  it("move_message and set_flags: unknown source or destination is FORBIDDEN, exactly like a denied one", async () => {
    const attempts = [
      () => moveMessageTool(ctx, { ref: ref("dot", "NoSuchFolder"), destination: "Finance" }),
      () => moveMessageTool(ctx, { ref: ref("dot", "INBOX"), destination: "NoSuchFolder" }),
      () => moveMessageTool(ctx, { ref: ref("dot", "INBOX"), destination: "Secret" }),
      () => setFlagsTool(ctx, { refs: [ref("dot", "NoSuchFolder")], add: ["\\Seen"] }),
      () => setFlagsTool(ctx, { refs: [ref("dot", "INBOX"), ref("dot", "Secret")], add: ["\\Seen"] }),
    ];
    for (const run of attempts) await expect(run()).rejects.toBeInstanceOf(PolicyError);
    expect(withImap).not.toHaveBeenCalled();
  });
});

describe("folder list cache", () => {
  it("one listing serves repeated calls; an unknown name refreshes at most once per interval", async () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date("2026-06-01T00:00:00Z"));
      await read("cached", "INBOX");
      await read("cached", "inbox.Sub");
      await read("cached", "Finance");
      expect(backend.listFolders.mock.calls.filter((c) => c[0] === "cached")).toHaveLength(1);

      await expect(read("cached", "Nope1")).rejects.toMatchObject({ code: "NOT_FOUND" }); // list is fresh: no refresh
      expect(backend.listFolders.mock.calls.filter((c) => c[0] === "cached")).toHaveLength(1);

      vi.advanceTimersByTime(6_000);
      lists.cached = [...DOT, folder("Brand.New", ".")]; // created on the server since
      rule("cached", "Brand/*", "read_body", "deny");
      expect((await read("cached", "Brand.New")).bodyDenied).toBe(true);
      expect(backend.listFolders.mock.calls.filter((c) => c[0] === "cached")).toHaveLength(2);

      vi.advanceTimersByTime(31_000); // TTL: the list is reloaded even for a known name
      await read("cached", "INBOX");
      expect(backend.listFolders.mock.calls.filter((c) => c[0] === "cached")).toHaveLength(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it("probing with made-up names does not hit the server once per call", async () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date("2026-07-01T00:00:00Z"));
      await read("probe", "INBOX");
      for (let i = 0; i < 20; i++) await read("probe", `made.up.${i}`).catch(() => undefined);
      expect(backend.listFolders.mock.calls.filter((c) => c[0] === "probe")).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });
});
