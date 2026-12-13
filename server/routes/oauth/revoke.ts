import { setResponseHeader, setResponseStatus } from "h3";
import { revokeToken } from "../../utils/oauthTokens";
import { notFoundBody, oauthBodyError, oauthError, overLimit, protocolLimiters, readProtocolBody, tokenClientKey } from "../../utils/oauthProtocol";

// POST /oauth/revoke (RFC 7009). Shares its per-client 60 per 15 min counter (and the coarse per-IP one) with /oauth/token.
export default defineEventHandler(async (event) => {
  if (event.method !== "POST") return notFoundBody(event);
  const l = protocolLimiters();
  if (overLimit(event, l.tokenIp)) return { error: "rate_limited" };

  let b: Record<string, unknown>;
  try { b = await readProtocolBody(event); } catch (e) { return oauthBodyError(event, e); }
  if (overLimit(event, l.tokenClient, tokenClientKey(event, b))) return { error: "rate_limited" };

  const f = revokeToken(b);
  if (f) return oauthError(event, f.code, f.desc);
  setResponseHeader(event, "Cache-Control", "no-store");
  setResponseStatus(event, 200);
  return {};
});
