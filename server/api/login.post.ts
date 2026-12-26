import { defineEventHandler, sendNoContent, setResponseHeader } from "h3";
import { getDb } from "../core/db/database";
import { hashPassword, needsRehash, verifyPassword } from "../core/auth/password";
import { apiError } from "../utils/apiError";
import { loginFailureCeiling, loginLimiter, TOO_MANY_ATTEMPTS } from "../utils/bootstrap";
import { readJsonBody } from "../utils/readJson";
import { adminClaims } from "../utils/requireAdmin";
import { enforceRateLimit, tooManyRequests } from "../utils/rateLimit";
import { newCsrfToken, regenerateAdminSession } from "../utils/session";

export default defineEventHandler(async (event) => {
  enforceRateLimit(event, loginLimiter, TOO_MANY_ATTEMPTS);
  const { password } = await readJsonBody(event);
  // Counted before the (slow) password check so a burst of concurrent guesses cannot all slip under the ceiling.
  const attempt = loginFailureCeiling.begin();
  if (attempt.limited) tooManyRequests(event, attempt.retryAfter, TOO_MANY_ATTEMPTS);
  const db = getDb();
  const row = db.prepare("SELECT password_hash, session_epoch FROM admin WHERE id = 1").get() as { password_hash: string; session_epoch: number } | undefined;
  if (!row || typeof password !== "string" || password.length > 1024 || !(await verifyPassword(password, row.password_hash))) {
    apiError(401, "invalid_credentials", "Wrong password. Try again.");
  }
  attempt.succeeded();
  loginLimiter.reset(event);
  let hash = row.password_hash;
  if (needsRehash(hash)) { // stored with weaker scrypt parameters than today's: upgrade now that we hold the plaintext
    const upgraded = await hashPassword(password);
    // only if the hash is still the one we verified; sessions are bound to the stored hash, so keep the claims in step
    if (db.prepare("UPDATE admin SET password_hash = ? WHERE id = 1 AND password_hash = ?").run(upgraded, hash).changes) hash = upgraded;
  }
  const csrf = newCsrfToken();
  await regenerateAdminSession(event, { ...adminClaims(hash, row.session_epoch), csrf });
  setResponseHeader(event, "X-CSRF-Token", csrf); // the old token died with the old session
  return sendNoContent(event);
});
