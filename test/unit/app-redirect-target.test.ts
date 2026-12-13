import { describe, it, expect } from "vitest";
import { httpRedirectUrl, protocolErrorOf } from "../../app/composables/redirectTarget";

describe("protocol-error redirect target", () => {
  it.each(["javascript:alert(1)", "data:text/html,x", "ftp://x/", "not a url", "", null, 5])("never accepts %s", (v) => expect(httpRedirectUrl(v)).toBeNull());
  it("exposes the error code and the full destination for display", () => {
    const e = protocolErrorOf("https://evil.example/cb?error=unsupported_response_type&state=s");
    expect(e).toEqual({ code: "unsupported_response_type", description: "", url: "https://evil.example/cb?error=unsupported_response_type&state=s" });
  });
  it("returns null for a non-http(s) destination", () => expect(protocolErrorOf("javascript:alert(1)")).toBeNull());
});
