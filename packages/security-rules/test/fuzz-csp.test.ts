import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { effectiveSources, hasBareWildcard, hasExactToken, hasNonceOrHashSource, parseCspDirectives } from "../src/util/csp.js";
import { RULESET } from "../src/index.js";
import { makeHttpObservation, makeObservations, makeTarget } from "./helpers.js";

/**
 * Fuzz-style testing (spec #40) for the CSP directive parser added in
 * V1.2.6 (CSP deep analysis), complementing fuzz-header-parsers.test.ts
 * (which already exercises WEB-CSP-002/WEB-CSP-003 as part of RULESET, but
 * only with single random strings in one header slot at a time). This file
 * additionally fuzzes parseCspDirectives() directly, and CSP values shaped
 * more like real (if adversarial) multi-directive policies, since a CSP
 * header's internal `;`/whitespace structure is considerably richer than
 * the other header parsers already covered.
 */
describe("fuzz: parseCspDirectives and friends never crash on arbitrary CSP values", () => {
  it("an arbitrary string always parses to a Map without throwing", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 500 }), (raw) => {
        const directives = parseCspDirectives(raw);
        expect(directives).toBeInstanceOf(Map);
        for (const [name, tokens] of directives) {
          expect(typeof name).toBe("string");
          expect(Array.isArray(tokens)).toBe(true);
        }
      }),
      { numRuns: 2000 }
    );
  });

  it("CSP-flavored characters (semicolons, quotes, wildcards, whitespace) never escape the well-formed contract", () => {
    const alphabet = [
      "a",
      "A",
      "0",
      ";",
      " ",
      "\t",
      "'",
      "\"",
      "*",
      "-",
      "_",
      ":",
      "/",
      "script-src",
      "default-src",
      "'unsafe-inline'",
      "'unsafe-eval'",
      "'nonce-abc'",
      "'sha256-abc'"
    ];
    const cspish = fc.array(fc.constantFrom(...alphabet), { maxLength: 40 }).map((parts) => parts.join(" "));
    fc.assert(
      fc.property(cspish, (raw) => {
        const directives = parseCspDirectives(raw);
        const script = effectiveSources(directives, "script-src", "default-src");
        if (script) {
          hasExactToken(script, "'unsafe-eval'");
          hasBareWildcard(script);
          hasNonceOrHashSource(script);
        }
      }),
      { numRuns: 2000 }
    );
  });

  it("is deterministic: parsing the identical raw value twice gives deeply-equal results", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (raw) => {
        const a = [...parseCspDirectives(raw).entries()];
        const b = [...parseCspDirectives(raw).entries()];
        expect(a).toEqual(b);
      }),
      { numRuns: 500 }
    );
  });

  it("an empty or whitespace-only value parses to an empty directive map", () => {
    expect(parseCspDirectives("").size).toBe(0);
    expect(parseCspDirectives("   ").size).toBe(0);
    expect(parseCspDirectives(";;;").size).toBe(0);
  });

  it("every RULESET rule survives an arbitrary fuzzed CSP header value end-to-end, never throwing", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 400 }), (raw) => {
        const observations = makeObservations({ http: makeHttpObservation({ headers: { "content-security-policy": raw } }) });
        for (const rule of RULESET) {
          const result = rule.evaluate({ target: makeTarget(), observations });
          expect(Array.isArray(result.findings)).toBe(true);
        }
      }),
      { numRuns: 1000 }
    );
  });
});
