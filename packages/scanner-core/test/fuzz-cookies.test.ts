import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { parseCookieObservations } from "../src/http/cookies.js";

/**
 * Fuzz-style testing (spec #40) for the Set-Cookie structural parser. A
 * Set-Cookie header is attacker-influenced (the target server controls it
 * entirely), so a malformed or adversarial value must never crash
 * acquisition - it should produce a best-effort structural observation
 * instead. This never asserts what a specific finding says (golden/
 * cookies.test.ts does that) - only that the parser itself is total: it
 * never throws, never hangs, and always returns a well-formed array.
 */
describe("fuzz: parseCookieObservations never crashes on arbitrary Set-Cookie values", () => {
  it("an arbitrary single Set-Cookie string always yields a well-formed CookieObservation array", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (raw) => {
        const result = parseCookieObservations({ "set-cookie": raw });
        expect(Array.isArray(result)).toBe(true);
        if (raw.length > 0) {
          expect(result).toHaveLength(1);
          const cookie = result[0]!;
          expect(typeof cookie.name).toBe("string");
          expect(typeof cookie.secure).toBe("boolean");
          expect(typeof cookie.httpOnly).toBe("boolean");
          expect(typeof cookie.hasHostPrefix).toBe("boolean");
          expect(typeof cookie.hasSecurePrefix).toBe("boolean");
          if (cookie.sameSite !== undefined) {
            expect(["Strict", "Lax", "None"]).toContain(cookie.sameSite);
          }
        } else {
          expect(result).toEqual([]);
        }
      }),
      { numRuns: 2000 }
    );
  });

  it("an array of arbitrary Set-Cookie strings (multiple cookies) always yields one observation per non-empty entry", () => {
    fc.assert(
      fc.property(fc.array(fc.string({ maxLength: 200 }), { maxLength: 20 }), (entries) => {
        const result = parseCookieObservations({ "set-cookie": entries });
        expect(result).toHaveLength(entries.filter((e) => e.length > 0).length);
      }),
      { numRuns: 1000 }
    );
  });

  it("cookie/attribute-flavored characters (semicolons, equals signs, quotes, whitespace) never escape the well-formed contract", () => {
    const alphabet = ["a", "A", "0", "=", ";", " ", '"', "'", "_", "-", "__Host-", "__Secure-", "Secure", "HttpOnly", "SameSite"];
    const cookieish = fc.array(fc.constantFrom(...alphabet), { maxLength: 30 }).map((parts) => parts.join(""));
    fc.assert(
      fc.property(cookieish, (raw) => {
        const result = parseCookieObservations({ "set-cookie": raw });
        expect(Array.isArray(result)).toBe(true);
      }),
      { numRuns: 2000 }
    );
  });

  it("is deterministic: parsing the identical raw value twice gives a deeply-equal result", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (raw) => {
        const a = parseCookieObservations({ "set-cookie": raw });
        const b = parseCookieObservations({ "set-cookie": raw });
        expect(a).toEqual(b);
      }),
      { numRuns: 500 }
    );
  });

  it("no set-cookie header at all yields an empty array, never throws", () => {
    expect(parseCookieObservations({})).toEqual([]);
    expect(parseCookieObservations({ "content-type": "text/html" })).toEqual([]);
  });
});
