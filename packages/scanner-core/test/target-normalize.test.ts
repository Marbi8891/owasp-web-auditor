import { describe, expect, it } from "vitest";
import { normalizeTarget } from "../src/target/normalize.js";
import { InvalidTargetError } from "../src/errors.js";

describe("normalizeTarget", () => {
  it("defaults a bare hostname to https", () => {
    expect(normalizeTarget("example.com")).toMatchObject({
      protocol: "https:",
      hostname: "example.com",
      port: 443,
      origin: "https://example.com"
    });
  });

  it("treats example.com, https://example.com, https://EXAMPLE.com/ and https://example.com:443 as the same origin", () => {
    const inputs = ["example.com", "https://example.com", "https://EXAMPLE.com/", "https://example.com:443"];
    const origins = inputs.map((i) => normalizeTarget(i).origin);
    expect(new Set(origins).size).toBe(1);
    expect(origins[0]).toBe("https://example.com");
  });

  it("keeps a non-default port in the origin", () => {
    expect(normalizeTarget("https://example.com:8443").origin).toBe("https://example.com:8443");
  });

  it("preserves an explicit http scheme", () => {
    expect(normalizeTarget("http://example.com").protocol).toBe("http:");
    expect(normalizeTarget("http://example.com").origin).toBe("http://example.com");
  });

  it("stores IPv6 literals without brackets on .hostname but with brackets in origin", () => {
    const target = normalizeTarget("https://[2001:db8::1]:8443");
    expect(target.hostname).toBe("2001:db8::1");
    expect(target.origin).toBe("https://[2001:db8::1]:8443");
  });

  it("rejects empty input", () => {
    expect(() => normalizeTarget("")).toThrow(InvalidTargetError);
    expect(() => normalizeTarget("   ")).toThrow(InvalidTargetError);
  });

  it("rejects unparsable input", () => {
    expect(() => normalizeTarget("not a url!! http://")).toThrow(InvalidTargetError);
  });

  it("rejects unsupported protocols", () => {
    expect(() => normalizeTarget("ftp://example.com")).toThrow(InvalidTargetError);
    expect(() => normalizeTarget("javascript:alert(1)")).toThrow(InvalidTargetError);
    expect(() => normalizeTarget("file:///etc/passwd")).toThrow(InvalidTargetError);
  });

  it("rejects an invalid port", () => {
    expect(() => normalizeTarget("https://example.com:99999")).toThrow(InvalidTargetError);
  });
});
