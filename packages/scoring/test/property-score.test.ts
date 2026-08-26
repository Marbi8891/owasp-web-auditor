import fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { CheckEvaluation, Finding } from "@owasp-web-auditor/contracts";
import { computeScore } from "../src/score.js";

/**
 * Property-based coverage for the scoring model (spec #39): score.value and
 * score.coverage are the two numbers this entire tool is ultimately judged
 * by, so "always within bounds, for ANY combination of findings" is worth
 * more than another hand-picked example. The existing example tests
 * (score.test.ts) already have a manual 20-iteration bounds loop; this
 * generalizes that into a real generator over severity/confidence
 * combinations and evaluation-status mixes, which covers combinations no
 * one would think to write by hand (e.g. 15 LOW-confidence CRITICALs mixed
 * with 3 HIGH-confidence INFOs).
 */
const severityArb = fc.constantFrom("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") as fc.Arbitrary<Finding["severity"]>;
const confidenceArb = fc.constantFrom("HIGH", "MEDIUM", "LOW") as fc.Arbitrary<Finding["confidence"]>;
const statusArb = fc.constantFrom(
  "EVALUATED",
  "PARTIAL",
  "NOT_APPLICABLE",
  "FAILED",
  "UNKNOWN"
) as fc.Arbitrary<CheckEvaluation["status"]>;

function makeFinding(severity: Finding["severity"], confidence: Finding["confidence"], i: number): Finding {
  return {
    ruleId: "WEB-CSP-001",
    ruleVersion: 1,
    fingerprint: `fingerprint-${i}`,
    title: "t",
    category: "HEADERS",
    severity,
    confidence,
    scope: { kind: "ORIGIN", origin: "https://example.com" },
    evidence: {},
    technicalImpact: "",
    businessExplanation: "",
    remediation: { summary: "" },
    references: []
  };
}

function makeEvaluation(status: CheckEvaluation["status"], i: number): CheckEvaluation {
  return { ruleId: `RULE-${i}`, ruleVersion: 1, status };
}

describe("property: computeScore stays within contract bounds for any input", () => {
  it("score.value is always in [0, 100] and score.coverage is always in [0, 1], for any mix of findings and evaluation statuses", () => {
    fc.assert(
      fc.property(
        fc.array(fc.tuple(severityArb, confidenceArb), { maxLength: 40 }),
        fc.array(statusArb, { minLength: 1, maxLength: 20 }),
        (findingSpecs, statuses) => {
          const findings = findingSpecs.map(([severity, confidence], i) => makeFinding(severity, confidence, i));
          const evaluations = statuses.map((status, i) => makeEvaluation(status, i));
          const score = computeScore(findings, evaluations);

          expect(score.value).toBeGreaterThanOrEqual(0);
          expect(score.value).toBeLessThanOrEqual(100);
          expect(Number.isInteger(score.value) || Number.isFinite(score.value)).toBe(true);
          expect(score.coverage).toBeGreaterThanOrEqual(0);
          expect(score.coverage).toBeLessThanOrEqual(1);
          expect(score.penalties).toHaveLength(findings.length);
        }
      ),
      { numRuns: 500 }
    );
  });

  it("LOW-confidence findings NEVER reduce the score, regardless of how many or how severe (spec invariant: LOW CONFIDENCE -> ZERO SCORE PENALTY)", () => {
    fc.assert(
      fc.property(fc.array(severityArb, { maxLength: 30 }), (severities) => {
        const findings = severities.map((severity, i) => makeFinding(severity, "LOW", i));
        const score = computeScore(findings, [makeEvaluation("EVALUATED", 0)]);
        expect(score.value).toBe(100);
        expect(score.penalties.every((p) => p.effectivePenalty === 0)).toBe(true);
      }),
      { numRuns: 200 }
    );
  });

  it("computeScore is a pure function: identical input always produces a deeply-equal result", () => {
    fc.assert(
      fc.property(
        fc.array(fc.tuple(severityArb, confidenceArb), { maxLength: 20 }),
        fc.array(statusArb, { minLength: 1, maxLength: 10 }),
        (findingSpecs, statuses) => {
          const findings = findingSpecs.map(([severity, confidence], i) => makeFinding(severity, confidence, i));
          const evaluations = statuses.map((status, i) => makeEvaluation(status, i));
          expect(computeScore(findings, evaluations)).toEqual(computeScore(findings, evaluations));
        }
      ),
      { numRuns: 200 }
    );
  });

  it("adding one more finding never INCREASES the score (penalties only ever subtract or no-op, never add)", () => {
    fc.assert(
      fc.property(
        fc.array(fc.tuple(severityArb, confidenceArb), { maxLength: 20 }),
        severityArb,
        confidenceArb,
        (findingSpecs, extraSeverity, extraConfidence) => {
          const findings = findingSpecs.map(([severity, confidence], i) => makeFinding(severity, confidence, i));
          const evaluations = [makeEvaluation("EVALUATED", 0)];
          const before = computeScore(findings, evaluations).value;
          const after = computeScore([...findings, makeFinding(extraSeverity, extraConfidence, findings.length)], evaluations).value;
          expect(after).toBeLessThanOrEqual(before);
        }
      ),
      { numRuns: 300 }
    );
  });
});
