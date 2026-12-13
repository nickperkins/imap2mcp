/** Only ever navigate to an absolute http(s) URL (the client's registered redirect URI); returns its normalised form. */
export function httpRedirectUrl(redirectTo: unknown): string | null {
  if (typeof redirectTo !== "string") return null;
  let u: URL;
  try { u = new URL(redirectTo); } catch { return null; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  return u.toString();
}

export interface ProtocolError { code: string; description: string; url: string }

/** The OAuth error a protocol-error redirect carries, with the full destination, so the owner can see it before going. */
export function protocolErrorOf(redirectTo: unknown): ProtocolError | null {
  const url = httpRedirectUrl(redirectTo);
  if (!url) return null;
  const q = new URL(url).searchParams;
  return { code: q.get("error") || "invalid_request", description: q.get("error_description") || "", url };
}
