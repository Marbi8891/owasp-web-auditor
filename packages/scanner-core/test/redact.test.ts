import { describe, expect, it } from "vitest";
import { redactHeaders } from "../src/http/redact.js";

/**
 * Unit-level redaction coverage (spec #38): every known credential/token
 * carrier is dropped, case-insensitively, regardless of whether Node
 * represents it as a string or an array (Set-Cookie). Deliberately also
 * proves the NEGATIVE case - a challenge header like WWW-Authenticate is
 * kept, not swept up by an over-broad "contains auth" pattern - since a
 * redaction bug can fail in either direction (leaking a secret, or
 * silently discarding real evidence) and both need their own test.
 */
describe("redactHeaders (spec #29/#38)", () => {
  const SENSITIVE_NAMES = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-access-token",
    "x-session-token",
    "x-refresh-token",
    "x-forwarded-authorization"
  ];

  it.each(SENSITIVE_NAMES)("drops '%s' entirely, not just masks it", (name) => {
    const result = redactHeaders({ [name]: "super-secret-value" });
    expect(result[name]).toBeUndefined();
    expect(Object.keys(result)).toEqual([]);
  });

  it.each(SENSITIVE_NAMES)("drops '%s' regardless of case", (name) => {
    const result = redactHeaders({ [name.toUpperCase()]: "super-secret-value" });
    expect(Object.keys(result)).toEqual([]);
  });

  it("drops Set-Cookie even when Node represents it as an array (its real shape for multiple cookies)", () => {
    const result = redactHeaders({ "set-cookie": ["a=1", "b=2"] });
    expect(result["set-cookie"]).toBeUndefined();
  });

  it("does NOT drop WWW-Authenticate - it's a challenge header (e.g. 'Basic realm=...'), not a credential, and can itself be security-relevant evidence", () => {
    const result = redactHeaders({ "www-authenticate": 'Basic realm="Restricted"' });
    expect(result["www-authenticate"]).toBe('Basic realm="Restricted"');
  });

  it("does NOT drop Proxy-Authenticate for the same reason", () => {
    const result = redactHeaders({ "proxy-authenticate": "Basic" });
    expect(result["proxy-authenticate"]).toBe("Basic");
  });

  it("leaves ordinary security headers completely untouched", () => {
    const result = redactHeaders({
      "content-security-policy": "default-src 'self'",
      "x-content-type-options": "nosniff",
      "strict-transport-security": "max-age=31536000"
    });
    expect(result).toEqual({
      "content-security-policy": "default-src 'self'",
      "x-content-type-options": "nosniff",
      "strict-transport-security": "max-age=31536000"
    });
  });

  it("normalizes every retained header name to lowercase", () => {
    const result = redactHeaders({ "X-Content-Type-Options": "nosniff" });
    expect(result["x-content-type-options"]).toBe("nosniff");
    expect(result["X-Content-Type-Options"]).toBeUndefined();
  });

  it("skips undefined header values without crashing (Node's IncomingHttpHeaders type allows this)", () => {
    const result = redactHeaders({ "x-maybe-present": undefined, "x-content-type-options": "nosniff" });
    expect(result).toEqual({ "x-content-type-options": "nosniff" });
  });

  it("handles an empty header set without crashing", () => {
    expect(redactHeaders({})).toEqual({});
  });
});
