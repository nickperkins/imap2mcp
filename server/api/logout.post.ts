import { defineEventHandler, sendNoContent } from "h3";
import { getAdminSession, clearAdminSession } from "../utils/session";
import { isCurrentAdminSession, revokeAdminSessions } from "../utils/requireAdmin";

// Idempotent: signing out without a session is not an error. CSRF is enforced by server/middleware/03.csrf.ts.
// A signed-in logout bumps the admin's session epoch: every copy of every admin session is dead, also after a restart.
// An anonymous or stale session must not do that, or anyone could sign the admin out.
export default defineEventHandler(async (event) => {
  if (isCurrentAdminSession(await getAdminSession(event))) revokeAdminSessions();
  await clearAdminSession(event);
  return sendNoContent(event);
});
