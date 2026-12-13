import { describe, it, expect } from "vitest";
import { mkdtempSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import Database from "better-sqlite3";
import { readFileSync } from "fs";
import { migrationsFolder, openDatabase } from "../../server/core/db/database.js";

function applySql(raw: Database.Database, file: string) {
  for (const stmt of readFileSync(join(migrationsFolder(), file), "utf8").split("--> statement-breakpoint")) {
    if (stmt.trim()) raw.exec(stmt);
  }
}

describe("drizzle migrations", () => {
  it("creates all tables on a fresh DB with FKs enforced", () => {
    const { raw } = openDatabase(join(mkdtempSync(join(tmpdir(), "db-")), "t.db"));
    const names = (raw.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as { name: string }[]).map((r) => r.name);
    for (const t of ["admin", "mailboxes", "oauth_clients", "policy_rules", "oauth_codes", "oauth_tokens"]) expect(names).toContain(t);
    expect(raw.pragma("foreign_keys", { simple: true })).toBe(1);
    expect(() => raw.prepare("INSERT INTO admin (id, password_hash) VALUES (2, 'x')").run()).toThrow();
    raw.prepare("INSERT INTO oauth_clients (client_id, redirect_uris) VALUES ('c','[]')").run();
    expect(names).not.toContain("grants");
    expect(() => raw.prepare("INSERT INTO policy_rules (id, client_id, mailbox_id, folder, operation, effect) VALUES ('r','c','nope','*','search','allow')").run()).toThrow();
    raw.close();
  });
  it("admin.session_epoch starts at 0 on a fresh database and on an admin row that predates migration 0003", () => {
    const fresh = openDatabase(join(mkdtempSync(join(tmpdir(), "db-")), "t.db")).raw;
    fresh.prepare("INSERT INTO admin (id, password_hash) VALUES (1, 'h')").run();
    expect(fresh.prepare("SELECT session_epoch FROM admin").get()).toEqual({ session_epoch: 0 });
    fresh.close();

    const old = new Database(":memory:");
    for (const f of ["0000_melodic_proteus.sql", "0001_policy_rules.sql", "0002_audit_and_mailbox_status.sql"]) applySql(old, f);
    old.prepare("INSERT INTO admin (id, password_hash) VALUES (1, 'h')").run();
    applySql(old, "0003_admin_session_epoch.sql");
    expect(old.prepare("SELECT password_hash, session_epoch FROM admin").get()).toEqual({ password_hash: "h", session_epoch: 0 });
    old.close();
  });
  it("is idempotent when reopened", () => {
    const p = join(mkdtempSync(join(tmpdir(), "db-")), "t.db");
    openDatabase(p).raw.close();
    openDatabase(p).raw.close();
  });
});
