import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { InvalidTargetError } from "../src/errors.js";
import { normalizeTarget } from "../src/target/normalize.js";

/**
 * Fuzz-style testing (spec #40) - no dedicated fuzzing infra, just
 * fast-check's raw string generator thrown at the URL parser with no
 * structure at all (unlike property-ip-classify.test.ts, which targets
 * specific known-shape inputs). The only claim under test is the weakest,
 * most important one: normalizeTarget NEVER throws anything other than
 * InvalidTargetError, and NEVER hangs, no matter how malformed the input.
 * A `ScanTarget` it DOES return must also be internally well-formed enough
 * that nothing downstream would choke on it.
 */
describe("fuzz: normalizeTarget never crashes or hangs on arbitrary input", () => {
  it("any string either returns a well-formed ScanTarget or throws InvalidTargetError - nothing else, ever", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 500 }), (input) => {
        try {
          const target = normalizeTarget(input);
          expect(target.protocol === "http:" || target.protocol === "https:").toBe(true);
          expect(target.hostname.length).toBeGreaterThan(0);
          expect(target.port).toBeGreaterThanOrEqual(1);
          expect(target.port).toBeLessThanOrEqual(65535);
          expect(target.origin.startsWith(target.protocol)).toBe(true);
        } catch (err) {
          expect(err).toBeInstanceOf(InvalidTargetError);
        }
      }),
      { numRuns: 3000 }
    );
  });

  it("fuzzing with URL-flavored characters specifically (protocol-ish prefixes, @, brackets, percent-encoding) still never escapes the InvalidTargetError contract", () => {
    const alphabet = [
      "a", "b", "c", "A", "B", "C", "0", "1", "2",
      ":", "/", "@", "[", "]", "%", ".", "-", "_", "#", "?", "&", "=", "~", " ", "\t"
    ];
    const urlish = fc.array(fc.constantFrom(...alphabet), { maxLength: 100 }).map((chars) => chars.join(""));
    fc.assert(
      fc.property(urlish, (input) => {
        try {
          normalizeTarget(input);
        } catch (err) {
          expect(err).toBeInstanceOf(InvalidTargetError);
        }
      }),
      { numRuns: 3000 }
    );
  });

  it("is deterministic: fuzzing input twice through normalizeTarget gives the identical result or the identical thrown error message", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (input) => {
        const run = () => {
          try {
            return { ok: true as const, value: normalizeTarget(input) };
          } catch (err) {
            return { ok: false as const, message: err instanceof Error ? err.message : String(err) };
          }
        };
        expect(run()).toEqual(run());
      }),
      { numRuns: 1000 }
    );
  });
});
