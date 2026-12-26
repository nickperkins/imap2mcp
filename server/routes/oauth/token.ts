import { getHeader, setResponseHeader } from "h3";
import { exchangeToken } from "../../utils/oauthTokens";
import { notFoundBody, oauthBodyError, oauthError, overLimit, protocolLimiters, readProtocolBody, tokenClientKey } from "../../utils/oauthProtocol";

// POST /oauth/token (RFC 6749 section 3.2). Any other method is a 404, as before.
export default defineEventHandler(async (event) => {
  if (event.method !== "POST") return notFoundBody(event);
  const l = protocolLimiters();
  if (overLimit(event, l.tokenIp)) return { error: "too_many_requests", error_description: "Too many token requests" };

  let b: Record<string, unknown>;
  try { b = await readProtocolBody(event); } catch (e) { return oauthBodyError(event, e); }
  if (overLimit(event, l.tokenClient, tokenClientKey(event, b))) return { error: "rate_limited" };

  const r = exchangeToken(b, !!getHeader(event, "authorization"));
  if (!r.ok) return oauthError(event, r.fail.code, r.fail.desc, r.fail.status);
  setResponseHeader(event, "Cache-Control", "no-store");
  setResponseHeader(event, "Pragma", "no-cache");
  return r.body;
});
