import { randomUUID } from "node:crypto";
import { getDb } from "~~/server/core/db/database";
import { verifyPKCE } from "~~/server/core/oauth/pkce";
import { ACCESS_TTL_MS, ALL_SCOPES, REFRESH_TTL_MS, newSecret, resourceUrl, sha256hex } from "~~/server/core/oauth/common";

export interface TokenSuccess { access_token: string; token_type: "Bearer"; expires_in: number; refresh_token: string; scope: string }
export interface TokenFailure { code: string; desc?: string; status?: number }
export type TokenOutcome = { ok: true; body: TokenSuccess } | { ok: false; fail: TokenFailure };

const fail = (code: string, desc?: string, status = 400): TokenOutcome => ({ ok: false, fail: { code, desc, status } });

/** Same rights, one string: deduplicated and in ALL_SCOPES order, so equal scope sets are equal strings. */
function canonicalScopes(scopes: string): string {
  const set = new Set(scopes.split(/\s+/));
  return ALL_SCOPES.filter((s) => set.has(s)).join(" ");
}

function issue(clientId: string, scopes: string, resource: string, familyId: string): TokenSuccess {
  const access = newSecret();
  const refresh = newSecret();
  const id = randomUUID();
  const now = Date.now();
  const canonical = canonicalScopes(scopes);
  getDb()
    .prepare(
      `INSERT INTO oauth_tokens (id, token_hash, refresh_hash, client_id, scopes, resource, expires_at, refresh_expires_at, family_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(id, sha256hex(access), sha256hex(refresh), clientId, canonical, resource,
      new Date(now + ACCESS_TTL_MS).toISOString(), new Date(now + REFRESH_TTL_MS).toISOString(), familyId);
  return { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL_MS / 1000, refresh_token: refresh, scope: canonical };
}

function clientOk(clientId: string): boolean {
  const c = getDb().prepare("SELECT disabled FROM oauth_clients WHERE client_id = ?").get(clientId) as { disabled: number } | undefined;
  return !!c && !c.disabled;
}

/** The /oauth/token logic (authorization_code and refresh_token grants), unchanged from the Express handler. */
export function exchangeToken(b: Record<string, unknown>, hasAuthorizationHeader: boolean): TokenOutcome {
  if (hasAuthorizationHeader) return fail("invalid_client", "Client authentication via Authorization header is not supported", 401);
  const grant = b.grant_type;
  const clientId = typeof b.client_id === "string" ? b.client_id : "";
  if (!clientId) return fail("invalid_request", "client_id required");
  if (!clientOk(clientId)) return fail("invalid_client", "Unknown or disabled client", 401);
  const db = getDb();

  if (b.resource !== undefined && b.resource !== resourceUrl()) return fail("invalid_target", "Unknown resource");

  if (grant === "authorization_code") {
    const code = typeof b.code === "string" ? b.code : "";
    const verifier = typeof b.code_verifier === "string" ? b.code_verifier : "";
    const redirectUri = typeof b.redirect_uri === "string" ? b.redirect_uri : "";
    if (!code || !verifier || !redirectUri) return fail("invalid_request", "code, code_verifier, redirect_uri required");
    const hash = sha256hex(code);
    const row = db.prepare("SELECT * FROM oauth_codes WHERE code_hash = ?").get(hash) as any;
    if (!row || row.client_id !== clientId) return fail("invalid_grant");
    // single use: claim atomically before any further check can leak timing of validity; the family is recorded in the same statement
    const familyId = randomUUID();
    const claimed = db.prepare("UPDATE oauth_codes SET used = 1, family_id = ? WHERE code_hash = ? AND used = 0").run(familyId, hash).changes;
    if (!claimed) {
      // replayed code (RFC 6749 4.1.2): whatever was issued from it is revoked, refresh rotations included
      if (row.family_id) db.prepare("UPDATE oauth_tokens SET revoked = 1 WHERE family_id = ? AND revoked = 0").run(row.family_id);
      return fail("invalid_grant", "Code already used");
    }
    if (new Date(row.expires_at).getTime() <= Date.now()) return fail("invalid_grant", "Code expired");
    if (row.redirect_uri !== redirectUri) return fail("invalid_grant", "redirect_uri mismatch");
    if (!verifyPKCE(verifier, row.code_challenge)) return fail("invalid_grant", "PKCE verification failed");
    return { ok: true, body: issue(clientId, row.scopes, row.resource, familyId) };
  }

  if (grant === "refresh_token") {
    const rt = typeof b.refresh_token === "string" ? b.refresh_token : "";
    if (!rt) return fail("invalid_request", "refresh_token required");
    const hash = sha256hex(rt);
    const row = db.prepare("SELECT * FROM oauth_tokens WHERE refresh_hash = ?").get(hash) as any;
    if (!row || row.client_id !== clientId) return fail("invalid_grant");
    const family = (row.family_id ?? row.id) as string;
    if (row.revoked) {
      // reuse of a rotated/revoked refresh token: treat as theft, kill every live token of its family
      db.prepare("UPDATE oauth_tokens SET revoked = 1 WHERE revoked = 0 AND (family_id = ? OR id = ?)").run(family, family);
      if (!row.family_id) {
        // rows from before families existed: also match the lineage the way it was detected back then
        db.prepare("UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ? AND scopes = ? AND resource = ? AND revoked = 0 AND created_at >= ?")
          .run(clientId, row.scopes, row.resource, row.created_at);
      }
      return fail("invalid_grant");
    }
    if (!row.refresh_expires_at || new Date(row.refresh_expires_at).getTime() <= Date.now()) return fail("invalid_grant", "Refresh token expired");

    // scope may only narrow
    const have = new Set(String(row.scopes).split(" "));
    let scopes = row.scopes as string;
    if (typeof b.scope === "string" && b.scope) {
      const asked = b.scope.split(/\s+/);
      if (!asked.every((s) => have.has(s))) return fail("invalid_scope");
      scopes = asked.join(" ");
    }
    const claimed = db.prepare("UPDATE oauth_tokens SET revoked = 1 WHERE id = ? AND revoked = 0").run(row.id).changes;
    if (!claimed) return fail("invalid_grant");
    return { ok: true, body: issue(clientId, scopes, row.resource, family) };
  }

  return fail("unsupported_grant_type");
}

/** RFC 7009: public clients identify by client_id and may only revoke their own tokens. */
export function revokeToken(b: Record<string, unknown>): TokenFailure | null {
  const token = typeof b.token === "string" ? b.token : "";
  const clientId = typeof b.client_id === "string" ? b.client_id : "";
  if (!token || !clientId) return { code: "invalid_request", desc: "token and client_id required" };
  const h = sha256hex(token);
  getDb()
    .prepare("UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ? AND (token_hash = ? OR refresh_hash = ?)")
    .run(clientId, h, h);
  return null;
}
