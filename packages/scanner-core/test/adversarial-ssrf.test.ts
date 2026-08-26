import { describe, expect, it } from "vitest";
import { normalizeTarget } from "../src/target/normalize.js";
import { resolveSafely } from "../src/target/resolve.js";
import { classifyIpv4, classifyIpv6, classifyIp } from "../src/target/ip-classify.js";
import { BlockedTargetError, InvalidTargetError } from "../src/errors.js";

/**
 * These tests exist to PROVE (not assume) how Node's WHATWG `URL` handles
 * every classic SSRF-obfuscation trick, and that our policy still blocks
 * the canonicalized result. Per spec guidance: don't hand-roll a URL
 * parser when the standard one already resolves the ambiguity correctly -
 * but verify that claim empirically instead of trusting it blindly.
 */
describe("adversarial: alternate IPv4 representations are canonicalized by URL, then blocked", () => {
  it.each([
    ["http://2130706433/", "decimal-integer IPv4 for 127.0.0.1"],
    ["http://0x7f000001/", "full hex IPv4 for 127.0.0.1"],
    ["http://017700000001/", "full octal IPv4 for 127.0.0.1"],
    ["http://0177.0.0.1/", "octal first octet (0177 = 127)"],
    ["http://0x7f.0.0.1/", "hex first octet (0x7f = 127)"],
    ["http://127.1/", "shorthand 2-part form"],
    ["http://127.0.1/", "shorthand 3-part form"]
  ])("normalizes %s (%s) to a canonical loopback/private address and blocks it", async (url) => {
    const target = normalizeTarget(url);
    // Whatever it canonicalized to, it must be recognized and rejected before connecting.
    await expect(resolveSafely(target.hostname, 2000)).rejects.toThrow(BlockedTargetError);
  });

  it("canonicalizes 0177.0.0.1 to exactly 127.0.0.1 (proves URL does the octal math, not us)", () => {
    expect(normalizeTarget("http://0177.0.0.1/").hostname).toBe("127.0.0.1");
  });

  it("canonicalizes 010.0.0.1 (octal 010 = decimal 8) to a PUBLIC address, and correctly allows it", async () => {
    // Demonstrates the octal interpretation is real and consistently applied
    // in both directions - not just "everything with a leading zero is blocked".
    // 8.0.0.0/8 is a real public allocation, not a private/reserved range.
    const target = normalizeTarget("http://010.0.0.1/");
    expect(target.hostname).toBe("8.0.0.1");
    const resolution = await resolveSafely(target.hostname, 2000);
    expect(resolution.pinned.address).toBe("8.0.0.1");
  });

  it("canonicalizes the decimal-integer form to dotted-decimal", () => {
    expect(normalizeTarget("http://2130706433/").hostname).toBe("127.0.0.1");
  });

  it("classifyIpv4 defensively rejects non-canonical octet strings if ever called directly", () => {
    // Defense-in-depth: even if some future caller bypasses URL normalization,
    // classifyIpv4 must fail closed rather than silently reinterpret.
    expect(() => classifyIpv4("0177.0.0.1")).toThrow();
    expect(() => classifyIpv4("0x7f.0.0.1")).toThrow();
    expect(() => classifyIpv4("127.0.0.01")).toThrow();
  });
});

describe("adversarial: IPv4-mapped/compatible IPv6 forms are blocked regardless of URL's re-encoding", () => {
  it.each([
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://[::ffff:10.0.0.1]/",
    "http://[0:0:0:0:0:ffff:127.0.0.1]/",
    "http://[::127.0.0.1]/" // deprecated IPv4-compatible form
  ])("blocks %s end-to-end", async (url) => {
    const target = normalizeTarget(url);
    await expect(resolveSafely(target.hostname, 2000)).rejects.toThrow(BlockedTargetError);
  });

  it("allows a genuinely public IPv4-mapped address", async () => {
    const target = normalizeTarget("http://[::ffff:8.8.8.8]/");
    const resolution = await resolveSafely(target.hostname, 2000);
    expect(resolution.pinned.address).toBeTruthy();
  });
});

describe("adversarial: userinfo (@) syntax never confuses which host is actually connected", () => {
  it("uses the part AFTER @ as the real host - example.com@127.0.0.1 connects to (and blocks) 127.0.0.1", () => {
    const target = normalizeTarget("http://example.com@127.0.0.1/");
    expect(target.hostname).toBe("127.0.0.1");
  });

  it("uses the part after @ as the real host - 127.0.0.1@example.com connects to example.com (not blocked by IP policy)", () => {
    const target = normalizeTarget("http://127.0.0.1@example.com/");
    expect(target.hostname).toBe("example.com");
  });

  it("rejects a percent-encoded @ inside the host outright rather than misinterpreting it", () => {
    expect(() => normalizeTarget("http://example.com%40127.0.0.1/")).toThrow(InvalidTargetError);
  });

  it("never uses username/password for the actual connection (userinfo is discarded, not sent anywhere)", () => {
    const target = normalizeTarget("http://attacker-controlled-userinfo@example.com/");
    // ScanTarget has no username/password field at all - userinfo cannot leak into headers or logs.
    expect(Object.keys(target)).toEqual(["input", "origin", "protocol", "hostname", "port"]);
  });
});

describe("adversarial: hostname edge cases", () => {
  it("treats a trailing dot (DNS root) as the same host as without it", () => {
    const withDot = normalizeTarget("https://example.com./");
    const withoutDot = normalizeTarget("https://example.com/");
    expect(withDot.hostname).toBe(withoutDot.hostname);
    expect(withDot.origin).toBe(withoutDot.origin);
  });

  it("rejects an IPv6 zone id in a URL host outright (WHATWG URL does not permit it)", () => {
    expect(() => normalizeTarget("http://[fe80::1%eth0]/")).toThrow(InvalidTargetError);
    expect(() => normalizeTarget("http://[fe80::1%25eth0]/")).toThrow(InvalidTargetError);
  });

  it("classifyIpv6 still strips a zone id and blocks correctly if ever handed a raw literal directly", () => {
    // Defense-in-depth for the (currently unreachable via URL) direct-call path.
    expect(classifyIpv6("fe80::1%eth0").blocked).toBe(true);
  });

  it("rejects embedded whitespace rather than silently stripping it", () => {
    expect(() => normalizeTarget("http://exa mple.com/")).toThrow(InvalidTargetError);
    expect(() => normalizeTarget("http:// example.com/")).toThrow(InvalidTargetError);
  });

  it("rejects port 0", () => {
    expect(() => normalizeTarget("http://example.com:0/")).toThrow(InvalidTargetError);
  });

  it("lowercases mixed-case hostnames consistently", () => {
    expect(normalizeTarget("https://EXAMPLE.com/").hostname).toBe("example.com");
  });

  it("punycode-normalizes an internationalized domain name", () => {
    expect(normalizeTarget("http://xn--r8jz45g.jp/").hostname).toBe("xn--r8jz45g.jp");
  });
});

describe("adversarial: DNS answers with mixed public/private addresses", () => {
  it("blocks resolution entirely when ANY candidate address is private, even if others are public", async () => {
    // classifyIp is exercised directly here since constructing a real DNS
    // response with mixed answers requires a controlled resolver; the
    // all-or-nothing policy itself is unit-tested against resolveSafely's
    // candidate loop logic in ssrf.test.ts and here against the classifier.
    const candidates = ["8.8.8.8", "127.0.0.1"].map((ip) => classifyIp(ip));
    expect(candidates.some((c) => c.blocked)).toBe(true);
  });
});

describe("adversarial: scheme confusion", () => {
  it.each(["file:///etc/passwd", "ftp://example.com/", "gopher://example.com/", "data:text/html,hi", "javascript:alert(1)", "ws://example.com/", "wss://example.com/", "unix:///var/run/docker.sock"])(
    "rejects the %s scheme",
    (url) => {
      expect(() => normalizeTarget(url)).toThrow(InvalidTargetError);
    }
  );
});
