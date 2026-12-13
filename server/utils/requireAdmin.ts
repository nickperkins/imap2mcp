import type { H3Event } from "h3";
import { passwordFingerprint } from "../core/auth/password";
import { getDb } from "../core/db/database";
import { apiError } from "./apiError";
import { getAdminSession, type AdminSession } from "./session";

export function adminExists(): boolean {
  return !!getDb().prepare("SELECT 1 FROM admin WHERE id = 1").get();
}

/** The claims a freshly signed-in session must carry for the given admin row state. */
export function adminClaims(passwordHash: string, sessionEpoch: number): Pick<AdminSession, "admin" | "epoch" | "pwf"> {
  return { admin: true, epoch: sessionEpoch, pwf: passwordFingerprint(passwordHash) };
}

/** True if the session is signed in AND matches the admin row's current epoch and password (so logout and password resets end it). */
export function isCurrentAdminSession(s: AdminSession): boolean {
  if (s.admin !== true) return false;
  const row = getDb().prepare("SELECT password_hash, session_epoch FROM admin WHERE id = 1").get() as { password_hash: string; session_epoch: number } | undefined;
  return !!row && s.epoch === row.session_epoch && s.pwf === passwordFingerprint(row.password_hash);
}

/** Log every admin session out, persistently: existing cookies carry the old epoch and are rejected from now on. */
export function revokeAdminSessions(): void {
  getDb().prepare("UPDATE admin SET session_epoch = session_epoch + 1 WHERE id = 1").run();
}

/** 401 apiError unless the session is a signed-in admin session that is still current for the admin row. */
export async function requireAdmin(event: H3Event): Promise<void> {
  if (isCurrentAdminSession(await getAdminSession(event))) return;
  apiError(401, "unauthorized", "Authentication required");
}
