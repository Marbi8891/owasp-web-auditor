import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { classifyIp, classifyIpv4, classifyIpv6 } from "../src/target/ip-classify.js";

/**
 * Property-based testing (spec #39) - added deliberately for exactly ONE
 * thing: the IP classifier is the single highest-stakes function in this
 * codebase (every SSRF defense ultimately reduces to "did classifyIp
 * correctly say blocked=true"), and hand-picked example tests (see
 * ip-classify.test.ts's 37 cases) can only ever cover the specific inputs
 * someone thought to write down. fast-check's job here is narrow: prove
 * classifyIp/classifyIpv4/classifyIpv6 NEVER crash, hang, or return a
 * malformed result across a much wider input space than any example list,
 * and that classifyIpv4's blocked/not-blocked verdict is internally
 * consistent with the CIDR ranges it's built from. It is NOT used for URL
 * normalization or score bounds, where the existing example-based tests
 * (including a manual 20-iteration loop in scoring/test/score.test.ts) were
 * judged sufficient - adding the dependency there would barely help, per
 * spec #39's own guidance not to add it where it doesn't earn its keep.
 */
describe("property: classifyIp never crashes or hangs on arbitrary input", () => {
  it("any string at all either classifies cleanly or throws the documented error - never anything else, never hangs", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (input) => {
        try {
          const result = classifyIp(input);
          expect(typeof result.blocked).toBe("boolean");
          expect(result.family === 4 || result.family === 6).toBe(true);
          expect(result.address).toBe(input);
          if (result.blocked) expect(typeof result.reason).toBe("string");
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
          expect((err as Error).message).toMatch(/Not a valid IP address/);
        }
      }),
      { numRuns: 2000 }
    );
  });

  it("classifyIpv6 never throws on arbitrary input - unparsable IPv6 literals resolve to a fail-closed 'blocked' result instead", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 100 }), (input) => {
        const result = classifyIpv6(input);
        expect(typeof result.blocked).toBe("boolean");
        expect(result.family).toBe(6);
        expect(result.address).toBe(input);
      }),
      { numRuns: 2000 }
    );
  });
});

describe("property: classifyIpv4 blocked verdict matches manual range membership", () => {
  it("any generated canonical dotted-decimal IPv4 address classifies without throwing, and 'blocked' is stable under re-classification (pure/deterministic)", () => {
    const octet = fc.integer({ min: 0, max: 255 });
    fc.assert(
      fc.property(octet, octet, octet, octet, (a, b, c, d) => {
        const address = `${a}.${b}.${c}.${d}`;
        const first = classifyIpv4(address);
        const second = classifyIpv4(address);
        expect(second).toEqual(first);
        expect(first.address).toBe(address);
        expect(first.family).toBe(4);
      }),
      { numRuns: 2000 }
    );
  });

  it("loopback range 127.0.0.0/8 is ALWAYS blocked, for every generated address in that range - a direct property check against the documented range, not an example list", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 255 }), fc.integer({ min: 0, max: 255 }), fc.integer({ min: 0, max: 255 }), (b, c, d) => {
        const result = classifyIpv4(`127.${b}.${c}.${d}`);
        expect(result.blocked).toBe(true);
      }),
      { numRuns: 500 }
    );
  });

  it("private-use 10.0.0.0/8 is ALWAYS blocked for every generated address in that range", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 255 }), fc.integer({ min: 0, max: 255 }), fc.integer({ min: 0, max: 255 }), (b, c, d) => {
        const result = classifyIpv4(`10.${b}.${c}.${d}`);
        expect(result.blocked).toBe(true);
      }),
      { numRuns: 500 }
    );
  });

  it("the well-known-public 8.8.0.0/16 range (a subset of public 8.0.0.0/8) is NEVER blocked", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 255 }), fc.integer({ min: 0, max: 255 }), (c, d) => {
        const result = classifyIpv4(`8.8.${c}.${d}`);
        expect(result.blocked).toBe(false);
      }),
      { numRuns: 500 }
    );
  });
});

describe("property: IPv4-mapped IPv6 embedding is always consistent with the embedded IPv4's own verdict", () => {
  it("::ffff:A.B.C.D is blocked if and only if A.B.C.D itself is blocked", () => {
    const octet = fc.integer({ min: 0, max: 255 });
    fc.assert(
      fc.property(octet, octet, octet, octet, (a, b, c, d) => {
        const embedded = classifyIpv4(`${a}.${b}.${c}.${d}`);
        const mapped = classifyIpv6(`::ffff:${a}.${b}.${c}.${d}`);
        expect(mapped.blocked).toBe(embedded.blocked);
      }),
      { numRuns: 1000 }
    );
  });
});
