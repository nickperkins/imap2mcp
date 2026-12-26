/**
 * Token families: every token minted from one authorization code (and its refresh rotations) shares a family_id,
 * so reuse of a rotated refresh token or replay of the code revokes the whole family whatever scope string it carries.
 * Drives exchangeToken() against a real in-memory SQLite database with all migrations applied.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import type Database from "better-sqlite3";

let raw: Database.Database;

vi.mock("~~/server/core/db/database", async () => {
  const actual = await vi.importActual<typeof import("../../server/core/db/database")>("../../server/core/db/database");
  return { ...actual, getDb: () => raw };
});

Object.assign(process.env, { BASE_URL: "http://localhost:3000", SESSION_SECRET: randomBytes(32).toString("hex") });

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const REDIRECT = "http://127.0.0.1:9/cb";
const CLIENT = "client-a";
const RESOURCE = "http://localhost:3000/mcp";

type Body = Record<string, unknown>;
let exchangeToken: (b: Body, hasAuthorizationHeader: boolean) => any;

beforeEach(async () => {
  const { openDatabase } = await import("../../server/core/db/database");
  raw = openDatabase(":memory:").raw;
  ({ exchangeToken } = await import("../../server/utils/oauthTokens"));
  for (const c of [CLIENT, "client-b"]) raw.prepare("INSERT INTO oauth_clients (client_id, redirect_uris) VALUES (?, '[]')").run(c);
});

/** Insert an authorization code the way the consent step does; returns the exchange request for it. */
function mintCode(scopes: string, clientId = CLIENT): Body {
  const code = randomBytes(24).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  raw.prepare("INSERT INTO oauth_codes (code_hash, client_id, redirect_uri, scopes, resource, code_challenge, expires_at) VALUES (?,?,?,?,?,?,?)")
    .run(sha(code), clientId, REDIRECT, scopes, RESOURCE, createHash("sha256").update(verifier).digest("base64url"), new Date(Date.now() + 60_000).toISOString());
  return { grant_type: "authorization_code", client_id: clientId, code, code_verifier: verifier, redirect_uri: REDIRECT };
}

const ok = (o: any) => { expect(o.ok).toBe(true); return o.body as { access_token: string; refresh_token: string; scope: string }; };
const refresh = (rt: string, scope?: string, clientId = CLIENT) =>
  exchangeToken({ grant_type: "refresh_token", client_id: clientId, refresh_token: rt, ...(scope ? { scope } : {}) }, false);
const row = (secret: string) => raw.prepare("SELECT * FROM oauth_tokens WHERE token_hash = ? OR refresh_hash = ?").get(sha(secret), sha(secret)) as any;
const live = (clientId = CLIENT) => (raw.prepare("SELECT COUNT(*) n FROM oauth_tokens WHERE client_id = ? AND revoked = 0").get(clientId) as { n: number }).n;

describe("refresh-token reuse detection covers the whole family", () => {
  it("revokes the attacker's tokens even when they refreshed with reordered or duplicated scopes", () => {
    const t1 = ok(exchangeToken(mintCode("mail:read mail:draft"), false));
    // attacker redeems the stolen RT1 first, under a different scope string with the same rights
    const t2 = ok(refresh(t1.refresh_token, "mail:draft mail:read mail:read"));
    expect(t2.scope).toBe("mail:read mail:draft");
    expect(live()).toBe(1);
    // the real client then presents RT1 again
    expect(refresh(t1.refresh_token)).toMatchObject({ ok: false, fail: { code: "invalid_grant" } });
    expect(live()).toBe(0);
    expect(row(t2.access_token).revoked).toBe(1);
    expect(refresh(t2.refresh_token)).toMatchObject({ ok: false, fail: { code: "invalid_grant" } });
  });

  it("revokes a narrowed descendant too, and leaves other clients and other families alone", () => {
    const t1 = ok(exchangeToken(mintCode("mail:read mail:draft"), false));
    const otherSession = ok(exchangeToken(mintCode("mail:read mail:draft"), false)); // same client, new consent
    const otherClient = ok(exchangeToken(mintCode("mail:read", "client-b"), false));
    const narrowed = ok(refresh(t1.refresh_token, "mail:read"));
    expect(refresh(t1.refresh_token).ok).toBe(false);
    expect(row(narrowed.access_token).revoked).toBe(1);
    expect(row(otherSession.access_token).revoked).toBe(0);
    expect(row(otherClient.access_token).revoked).toBe(0);
  });

  it("another client cannot use or burn the family with the token", () => {
    const t1 = ok(exchangeToken(mintCode("mail:read"), false));
    expect(refresh(t1.refresh_token, undefined, "client-b")).toMatchObject({ ok: false, fail: { code: "invalid_grant" } });
    expect(live()).toBe(1);
  });
});

describe("honest clients", () => {
  it("a normal rotation chain keeps working and stays in one family", () => {
    let t = ok(exchangeToken(mintCode("mail:read mail:organize"), false));
    const fam = row(t.access_token).family_id;
    expect(fam).toMatch(/^[0-9a-f-]{36}$/);
    for (let i = 0; i < 4; i++) {
      t = ok(refresh(t.refresh_token));
      expect(row(t.access_token).family_id).toBe(fam);
      expect(live()).toBe(1);
    }
  });

  it("narrowing keeps the family and only narrows; widening is refused without burning the token", () => {
    const t1 = ok(exchangeToken(mintCode("mail:read mail:draft"), false));
    const fam = row(t1.access_token).family_id;
    expect(refresh(t1.refresh_token, "mail:read mail:organize")).toMatchObject({ ok: false, fail: { code: "invalid_scope" } });
    expect(row(t1.refresh_token).revoked).toBe(0);
    const t2 = ok(refresh(t1.refresh_token, "mail:read"));
    expect(t2.scope).toBe("mail:read");
    expect(row(t2.access_token).family_id).toBe(fam);
    // the narrowed token cannot be widened again
    expect(refresh(t2.refresh_token, "mail:read mail:draft")).toMatchObject({ ok: false, fail: { code: "invalid_scope" } });
  });

  it("stores and returns scopes deduplicated and in canonical order", () => {
    const t1 = ok(exchangeToken(mintCode("mail:organize mail:read mail:organize"), false));
    expect(t1.scope).toBe("mail:read mail:organize");
    expect(row(t1.access_token).scopes).toBe("mail:read mail:organize");
    const t2 = ok(refresh(t1.refresh_token, "mail:organize mail:read mail:read"));
    expect(row(t2.access_token).scopes).toBe("mail:read mail:organize");
    const t3 = ok(refresh(t2.refresh_token, "mail:organize"));
    expect(row(t3.access_token).scopes).toBe("mail:organize");
  });
});

describe("authorization code replay", () => {
  it("revokes the access and refresh tokens issued from the first exchange, including rotations", () => {
    const req = mintCode("mail:read");
    const t1 = ok(exchangeToken(req, false));
    expect((raw.prepare("SELECT family_id FROM oauth_codes WHERE code_hash = ?").get(sha(req.code as string)) as any).family_id)
      .toBe(row(t1.access_token).family_id);
    const t2 = ok(refresh(t1.refresh_token));
    const bystander = ok(exchangeToken(mintCode("mail:read"), false));
    expect(live()).toBe(2);

    expect(exchangeToken(req, false)).toMatchObject({ ok: false, fail: { code: "invalid_grant", desc: "Code already used" } });
    expect(row(t2.access_token).revoked).toBe(1);
    expect(row(t1.refresh_token).revoked).toBe(1);
    expect(row(bystander.access_token).revoked).toBe(0);
    expect(refresh(t2.refresh_token).ok).toBe(false);
  });

  it("a replay by a different client changes nothing", () => {
    const req = mintCode("mail:read");
    const t1 = ok(exchangeToken(req, false));
    expect(exchangeToken({ ...req, client_id: "client-b" }, false).ok).toBe(false);
    expect(row(t1.access_token).revoked).toBe(0);
  });

  it("a replayed code from before families (no recorded family) is refused and revokes nothing", () => {
    const req = mintCode("mail:read");
    raw.prepare("UPDATE oauth_codes SET used = 1 WHERE code_hash = ?").run(sha(req.code as string));
    const other = ok(exchangeToken(mintCode("mail:read"), false));
    expect(exchangeToken(req, false)).toMatchObject({ ok: false, fail: { code: "invalid_grant" } });
    expect(row(other.access_token).revoked).toBe(0);
  });
});

describe("rows from before families (NULL family_id)", () => {
  const insertLegacy = (id: string, scopes: string, createdAt: string, revoked: number) =>
    raw.prepare("INSERT INTO oauth_tokens (id, token_hash, refresh_hash, client_id, scopes, resource, expires_at, refresh_expires_at, revoked, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
      .run(id, sha("at-" + id), sha("rt-" + id), CLIENT, scopes, RESOURCE, new Date(Date.now() + 3_600_000).toISOString(),
        new Date(Date.now() + 86_400_000).toISOString(), revoked, createdAt);

  it("a refresh starts the family at the row's own id, and later reuse revokes its descendants", () => {
    insertLegacy("legacy1", "mail:read mail:draft", "2026-01-01 00:00:00", 0);
    const t2 = ok(refresh("rt-legacy1", "mail:draft mail:read"));
    expect(row(t2.access_token).family_id).toBe("legacy1");
    const t3 = ok(refresh(t2.refresh_token));
    expect(row(t3.access_token).family_id).toBe("legacy1");
    expect(refresh("rt-legacy1").ok).toBe(false);
    expect(live()).toBe(0);
  });

  it("reuse of a legacy rotated token still revokes its legacy lineage and later family members", () => {
    insertLegacy("old", "mail:read", "2026-01-01 00:00:00", 1);
    insertLegacy("cur", "mail:read", "2026-01-02 00:00:00", 0);
    const next = ok(refresh("rt-cur")); // post-upgrade rotation of the legacy lineage
    expect(refresh("rt-old").ok).toBe(false);
    expect(row("at-cur").revoked).toBe(1);
    expect(row(next.access_token).revoked).toBe(1);
  });
});
