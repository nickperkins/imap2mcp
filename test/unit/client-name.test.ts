import { describe, it, expect } from "vitest";
import { sanitizeClientName, clientDisplayName } from "../../server/utils/dto-common";

describe("sanitizeClientName", () => {
  it("keeps ordinary names, including non-Latin text", () => {
    expect(sanitizeClientName("Claude")).toBe("Claude");
    expect(sanitizeClientName("Клод 日本語")).toBe("Клод 日本語");
  });
  it("strips bidi overrides and zero-width characters", () => {
    expect(sanitizeClientName("Cl\u202Eaude")).toBe("Claude");
    expect(sanitizeClientName("Cl\u200Baude\u2066")).toBe("Claude");
  });
  it("turns control whitespace into single spaces and trims", () => {
    expect(sanitizeClientName("  My\n\tClient \u0000 app  ")).toBe("My Client app");
  });
  it("caps the length after sanitising", () => {
    expect(sanitizeClientName("\u200B".repeat(500) + "a".repeat(300))).toBe("a".repeat(100));
  });
  it("returns an empty string for all-invisible or non-string input", () => {
    expect(sanitizeClientName("\u202E\u200B\u0007 ")).toBe("");
    expect(sanitizeClientName(42)).toBe("");
    expect(sanitizeClientName(null)).toBe("");
  });
  it("sanitises legacy names for display", () => {
    expect(clientDisplayName("Cl\u202Eaude")).toBe("Claude");
    expect(clientDisplayName("\u200B")).toBe("(unnamed)");
  });
});
