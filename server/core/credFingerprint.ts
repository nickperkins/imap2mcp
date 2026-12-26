import { createHmac, randomBytes } from "node:crypto";

const KEY_LABEL = "imap2mcp credential fingerprint v1";

/**
 * Fingerprint key for a sidecar process: HMAC-SHA256(rpc secret, label). The sidecar derives the same key from the
 * secret it reads on stdin (sidecar/internal/rpc), so the Node hand-off and the sidecar receive log lines match.
 * The key is never logged or stored; without it a fingerprint cannot be used to test password guesses.
 */
export function deriveFingerprintKey(sidecarSecret: string): Buffer {
  return createHmac("sha256", sidecarSecret).update(KEY_LABEL).digest();
}

const processKey = randomBytes(32);
let sidecarKey: Buffer | null = null;

/** Called by the supervisor when it spawns a sidecar, so connection tests fingerprint with that sidecar's key. */
export function setSidecarFingerprintKey(key: Buffer): void { sidecarKey = key; }

/** Called when that sidecar is stopped; a no-op if another sidecar's key has replaced it. */
export function clearSidecarFingerprintKey(key: Buffer): void { if (sidecarKey === key) sidecarKey = null; }

/** The running sidecar's key, else a random per-process key (nothing to correlate with then). */
export function activeFingerprintKey(): Buffer { return sidecarKey ?? processKey; }

// Field-prefixed so an identical user and password do not share a fingerprint. 64 bits is plenty to tell values apart.
const fp = (key: Buffer, field: "user" | "pass", v: string): string =>
  createHmac("sha256", key).update(`${field}\0${v}`, "utf8").digest("hex").slice(0, 16);

/**
 * Keyed, non-reversible diagnostic summary of a credential pair (same key + same input = same value; see
 * deriveFingerprintKey). Never contains the user or password themselves, nor their lengths.
 */
export function credFingerprint(key: Buffer, user: string, pass: string): Record<string, string | boolean> {
  return {
    user_fp: fp(key, "user", user),
    pass_fp: fp(key, "pass", pass),
    user_trim: user !== user.trim(),
    pass_trim: pass !== pass.trim(),
    pass_ascii: [...pass].every((c) => c.codePointAt(0)! < 0x80),
  };
}
