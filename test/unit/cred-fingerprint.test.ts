import { describe, it, expect } from "vitest";
import { activeFingerprintKey, clearSidecarFingerprintKey, credFingerprint, deriveFingerprintKey, setSidecarFingerprintKey } from "../../server/core/credFingerprint.js";
import { redact } from "../../server/core/log.js";

// Same vectors as sidecar/internal/rpc/fingerprint_test.go: Node and Go must derive identical values.
const SECRET = "0123456789abcdef0123456789abcdef";
const KEY_HEX = "96f403e543ed3d949cfa027f7d3bab9717786510e1e7a90dca40eaa7d0c8d710";

describe("credential fingerprint", () => {
  it("matches the sidecar's derivation for a fixed secret and credentials", () => {
    const key = deriveFingerprintKey(SECRET);
    expect(key.toString("hex")).toBe(KEY_HEX);
    expect(credFingerprint(key, "alice@example.test", "hunter2-Ünï")).toEqual({
      user_fp: "84e10d3349cc677d", pass_fp: "65c4af58c8114b22", user_trim: false, pass_trim: false, pass_ascii: false,
    });
  });

  it("is stable for the same key and password, and differs by key and by password", () => {
    const key = deriveFingerprintKey(SECRET);
    const a = credFingerprint(key, "u", "hunter2");
    expect(credFingerprint(key, "u", "hunter2").pass_fp).toBe(a.pass_fp);
    expect(credFingerprint(deriveFingerprintKey(SECRET + "x"), "u", "hunter2").pass_fp).not.toBe(a.pass_fp);
    expect(credFingerprint(key, "u", "hunter3").pass_fp).not.toBe(a.pass_fp);
    expect(credFingerprint(key, "same", "same").user_fp).not.toBe(credFingerprint(key, "same", "same").pass_fp);
  });

  it("carries no password length or unsalted hash fields, and no password material", () => {
    const out = credFingerprint(deriveFingerprintKey(SECRET), " user ", "p@ss word ");
    expect(Object.keys(out).sort()).toEqual(["pass_ascii", "pass_fp", "pass_trim", "user_fp", "user_trim"]);
    expect(out).toMatchObject({ user_trim: true, pass_trim: true, pass_ascii: true });
    expect(JSON.stringify(out)).not.toContain("p@ss");
  });

  it("keeps the diagnostic fields visible through log redaction", () => {
    const out = redact(credFingerprint(deriveFingerprintKey(SECRET), "u", "hunter2")) as Record<string, unknown>;
    expect(out.pass_fp).toBe(credFingerprint(deriveFingerprintKey(SECRET), "u", "hunter2").pass_fp);
    expect(out.pass_trim).toBe(false);
  });

  it("uses the running sidecar's key when set, a stable per-process key otherwise", () => {
    const fallback = activeFingerprintKey();
    expect(activeFingerprintKey().equals(fallback)).toBe(true);
    const k = deriveFingerprintKey(SECRET);
    setSidecarFingerprintKey(k);
    expect(activeFingerprintKey()).toBe(k);
    clearSidecarFingerprintKey(deriveFingerprintKey("other-secret-0123456789"));
    expect(activeFingerprintKey()).toBe(k); // another sidecar's key does not clear ours
    clearSidecarFingerprintKey(k);
    expect(activeFingerprintKey().equals(fallback)).toBe(true);
  });
});
