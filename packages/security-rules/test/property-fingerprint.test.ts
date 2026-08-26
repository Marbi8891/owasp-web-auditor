import fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { FindingScope } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../src/fingerprint.js";

/**
 * Property-based coverage for fingerprint determinism (spec #27/#39).
 * Stable fingerprints are the mechanism that lets a consumer track "is this
 * the same finding I saw last scan" across runs and scanner versions, so
 * the two properties that actually matter - PURE determinism (same input
 * -> same output, forever) and a stable output SHAPE (always exactly 32
 * lowercase hex characters) - are worth proving over a wide generated input
 * space rather than the handful of fixed rule IDs used elsewhere.
 */
const scopeArb: fc.Arbitrary<FindingScope> = fc.oneof(
  fc.record({ kind: fc.constant("ORIGIN" as const), origin: fc.webUrl() }),
  fc.record({ kind: fc.constant("HOST" as const), hostname: fc.domain() }),
  fc.record({ kind: fc.constant("CERTIFICATE" as const), hostname: fc.domain() }),
  fc.record({ kind: fc.constant("HEADER" as const), origin: fc.webUrl(), header: fc.string({ minLength: 1, maxLength: 40 }) })
);

describe("property: computeFingerprint (spec #27/#39)", () => {
  it("always returns exactly 32 lowercase hex characters, for any ruleId/scope/discriminator", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1, maxLength: 40 }), scopeArb, fc.string({ maxLength: 60 }), (ruleId, scope, discriminator) => {
        const fp = computeFingerprint(ruleId, scope, discriminator);
        expect(fp).toMatch(/^[0-9a-f]{32}$/);
      }),
      { numRuns: 1000 }
    );
  });

  it("is a pure function: identical (ruleId, scope, discriminator) always yields the identical fingerprint", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1, maxLength: 40 }), scopeArb, fc.string({ maxLength: 60 }), (ruleId, scope, discriminator) => {
        const a = computeFingerprint(ruleId, scope, discriminator);
        const b = computeFingerprint(ruleId, scope, discriminator);
        expect(a).toBe(b);
      }),
      { numRuns: 1000 }
    );
  });

  it("scope origin/hostname comparison is case-insensitive - identical up to case never changes the fingerprint", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1, maxLength: 20 }), fc.domain(), fc.string({ maxLength: 20 }), (ruleId, hostname, discriminator) => {
        const lower = computeFingerprint(ruleId, { kind: "HOST", hostname: hostname.toLowerCase() }, discriminator);
        const upper = computeFingerprint(ruleId, { kind: "HOST", hostname: hostname.toUpperCase() }, discriminator);
        expect(lower).toBe(upper);
      }),
      { numRuns: 300 }
    );
  });

  it("two different ruleIds NEVER collide, even with the identical scope and discriminator", () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 1, maxLength: 20 }),
        fc.string({ minLength: 1, maxLength: 20 }),
        scopeArb,
        fc.string({ maxLength: 20 }),
        (ruleIdA, ruleIdB, scope, discriminator) => {
          fc.pre(ruleIdA !== ruleIdB);
          const a = computeFingerprint(ruleIdA, scope, discriminator);
          const b = computeFingerprint(ruleIdB, scope, discriminator);
          expect(a).not.toBe(b);
        }
      ),
      { numRuns: 500 }
    );
  });
});
