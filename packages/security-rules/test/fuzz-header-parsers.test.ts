import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { RULESET } from "../src/index.js";
import { makeHttpObservation, makeObservations, makeTarget } from "./helpers.js";

/**
 * Fuzz-style testing (spec #40) for the header/policy PARSERS specifically -
 * complementing scanner-core's fuzz-target-normalize.test.ts (the URL
 * parser). Every rule in RULESET eventually parses a raw, attacker-influenced
 * header string (CSP's frame-ancestors regex, HSTS's max-age regex,
 * Referrer-Policy's comma-separated token walk, X-Frame-Options's
 * DENY/SAMEORIGIN comparison, X-Content-Type-Options's exact-match check,
 * the CORP/COOP/COEP recognized-value sets).
 * None of these should ever throw, hang, or return a malformed RuleResult,
 * no matter how garbled the header value is - a hostile or merely broken
 * server is exactly the kind of thing this scanner points itself at.
 * WEB-CORS-001 (V1.2.5) reads two headers together (Access-Control-Allow-Origin and
 * Access-Control-Allow-Credentials), so the "all header slots simultaneously" case below is what actually
 * exercises its combined-value logic. WEB-CSP-002/WEB-CSP-003's directive parser (V1.2.6) has its own
 * dedicated, more targeted fuzz file (fuzz-csp.test.ts) since its internal `;`-delimited structure is
 * considerably richer than a single-token header value - this file's single-random-string-per-header-slot
 * cases still exercise it too, just less deeply.
 *
 * This does NOT re-verify specific findings/severities (golden/*.test.ts
 * already does that with hand-picked edge cases) - it only asserts the
 * structural contract: evaluate() always returns a well-formed RuleResult
 * (status is one of the known enum values; findings is always an array;
 * every finding has the required shape) and never throws for ANY string
 * fuzzed into ANY of the header slots these rules read. Set-Cookie parsing
 * has its own dedicated fuzz file (scanner-core/test/fuzz-cookies.test.ts)
 * since that parser lives in scanner-core, not security-rules, and isn't
 * reached via getHeaderValue the way every rule here is.
 */
const FUZZED_HEADER_NAMES = [
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "strict-transport-security",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-resource-policy",
  "cross-origin-opener-policy",
  "cross-origin-embedder-policy",
  "access-control-allow-origin",
  "access-control-allow-credentials"
];

const VALID_STATUSES = new Set(["EVALUATED", "PARTIAL", "NOT_APPLICABLE", "FAILED", "UNKNOWN"]);

function assertWellFormedRuleResult(result: unknown): void {
  expect(result).toBeTruthy();
  const r = result as { status: string; findings: unknown[] };
  expect(VALID_STATUSES.has(r.status)).toBe(true);
  expect(Array.isArray(r.findings)).toBe(true);
  for (const f of r.findings) {
    const finding = f as Record<string, unknown>;
    expect(typeof finding["ruleId"]).toBe("string");
    expect(typeof finding["fingerprint"]).toBe("string");
    expect(finding["fingerprint"]).toMatch(/^[0-9a-f]{32}$/);
    expect(typeof finding["severity"]).toBe("string");
    expect(typeof finding["confidence"]).toBe("string");
  }
}

describe("fuzz: every RULESET rule.evaluate() survives arbitrary header values", () => {
  it("any single header set to an arbitrary fuzzed string never crashes any rule, over an HTTPS observation", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...FUZZED_HEADER_NAMES),
        fc.string({ maxLength: 300 }),
        (headerName, headerValue) => {
          const observations = makeObservations({
            http: makeHttpObservation({ headers: { [headerName]: headerValue } })
          });
          for (const rule of RULESET) {
            const result = rule.evaluate({ target: makeTarget(), observations });
            assertWellFormedRuleResult(result);
          }
        }
      ),
      { numRuns: 2000 }
    );
  });

  it("URL/policy-flavored characters specifically (semicolons, commas, quotes, CRLF-ish, backslashes) never escape the contract either", () => {
    const alphabet = [
      "a", "A", "0", ";", ",", "=", "\"", "'", " ", "\t", "\n", "\r",
      "-", "_", "(", ")", "*", "/", "\\", "<", ">"
    ];
    const policyish = fc.array(fc.constantFrom(...alphabet), { maxLength: 150 }).map((chars) => chars.join(""));
    fc.assert(
      fc.property(fc.constantFrom(...FUZZED_HEADER_NAMES), policyish, (headerName, headerValue) => {
        const observations = makeObservations({
          http: makeHttpObservation({ headers: { [headerName]: headerValue } })
        });
        for (const rule of RULESET) {
          const result = rule.evaluate({ target: makeTarget(), observations });
          assertWellFormedRuleResult(result);
        }
      }),
      { numRuns: 2000 }
    );
  });

  it("fuzzing ALL header slots simultaneously with independent random strings still never crashes any rule", () => {
    fc.assert(
      fc.property(
        fc.record(Object.fromEntries(FUZZED_HEADER_NAMES.map((name) => [name, fc.string({ maxLength: 200 })]))),
        (headers) => {
          const observations = makeObservations({ http: makeHttpObservation({ headers }) });
          for (const rule of RULESET) {
            const result = rule.evaluate({ target: makeTarget(), observations });
            assertWellFormedRuleResult(result);
          }
        }
      ),
      { numRuns: 1000 }
    );
  });

  it("is deterministic under fuzzing: evaluating the identical fuzzed headers twice gives deeply-equal results for every rule", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...FUZZED_HEADER_NAMES),
        fc.string({ maxLength: 200 }),
        (headerName, headerValue) => {
          const observations = makeObservations({
            http: makeHttpObservation({ headers: { [headerName]: headerValue } })
          });
          for (const rule of RULESET) {
            const a = rule.evaluate({ target: makeTarget(), observations });
            const b = rule.evaluate({ target: makeTarget(), observations });
            expect(a).toEqual(b);
          }
        }
      ),
      { numRuns: 500 }
    );
  });
});
