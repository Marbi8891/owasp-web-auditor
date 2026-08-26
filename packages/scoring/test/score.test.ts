import { describe, expect, it } from "vitest";
import type { CheckEvaluation, Finding } from "@owasp-web-auditor/contracts";
import { computeScore } from "../src/score.js";
import { computeCoverage } from "../src/coverage.js";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    ruleId: "WEB-CSP-001",
    ruleVersion: 1,
    fingerprint: "abc123",
    title: "test",
    category: "HEADERS",
    severity: "MEDIUM",
    confidence: "HIGH",
    scope: { kind: "ORIGIN", origin: "https://example.com" },
    evidence: {},
    technicalImpact: "",
    businessExplanation: "",
    remediation: { summary: "" },
    references: [],
    ...overrides
  };
}

function makeEvaluation(overrides: Partial<CheckEvaluation> = {}): CheckEvaluation {
  return { ruleId: "WEB-CSP-001", ruleVersion: 1, status: "EVALUATED", ...overrides };
}

describe("computeScore", () => {
  it("returns 100 with no findings", () => {
    const score = computeScore([], [makeEvaluation()]);
    expect(score.value).toBe(100);
  });

  it("is deterministic for the same input", () => {
    const findings = [makeFinding({ severity: "HIGH" }), makeFinding({ severity: "LOW" })];
    const evaluations = [makeEvaluation()];
    const a = computeScore(findings, evaluations);
    const b = computeScore(findings, evaluations);
    expect(a).toEqual(b);
  });

  it("never goes below 0 even with many CRITICAL findings", () => {
    const findings = Array.from({ length: 10 }, () => makeFinding({ severity: "CRITICAL", confidence: "HIGH" }));
    const score = computeScore(findings, [makeEvaluation()]);
    expect(score.value).toBe(0);
    expect(score.value).toBeGreaterThanOrEqual(0);
  });

  it("never exceeds 100", () => {
    const score = computeScore([], [makeEvaluation()]);
    expect(score.value).toBeLessThanOrEqual(100);
  });

  it("gives LOW-confidence findings zero effective penalty (spec #24/#32)", () => {
    const findings = [makeFinding({ severity: "CRITICAL", confidence: "LOW" })];
    const score = computeScore(findings, [makeEvaluation()]);
    expect(score.value).toBe(100);
    expect(score.penalties[0]!.effectivePenalty).toBe(0);
    expect(score.penalties[0]!.basePenalty).toBeGreaterThan(0);
    expect(score.ignoredLowConfidenceFindings).toBe(1);
  });

  it("applies full penalty for HIGH/MEDIUM confidence findings", () => {
    const findings = [makeFinding({ severity: "MEDIUM", confidence: "MEDIUM" })];
    const score = computeScore(findings, [makeEvaluation()]);
    expect(score.value).toBeLessThan(100);
    expect(score.penalties[0]!.effectivePenalty).toBe(score.penalties[0]!.basePenalty);
  });

  it("always stays within [0, 100]", () => {
    for (let i = 0; i < 20; i++) {
      const findings = Array.from({ length: i }, () => makeFinding({ severity: "HIGH", confidence: "HIGH" }));
      const score = computeScore(findings, [makeEvaluation()]);
      expect(score.value).toBeGreaterThanOrEqual(0);
      expect(score.value).toBeLessThanOrEqual(100);
    }
  });

  it("documents (does not fix here) the zero-coverage/100-score interaction: value=100 with coverage=0 is mathematically correct, honesty is enforced at the CLI display layer (spec #25)", () => {
    // With zero findings (the ONLY way coverage can be 0 - see
    // util/not-evaluated.ts: FAILED/UNKNOWN/NOT_APPLICABLE always carry
    // findings: []), the penalty-based formula correctly computes 100: zero
    // evidence of a problem is not the same claim as "verified secure", and
    // conflating them into a single number would throw away the very
    // distinction `coverage` exists to preserve. The presentation fix - never
    // showing a bare "100/100" for a 0%-coverage scan - lives in
    // apps/cli/format-human.ts (see apps/cli/test/format.test.ts's
    // "SECURITY INVARIANT" test), not here.
    const allFailed = [makeEvaluation({ status: "FAILED" }), makeEvaluation({ status: "UNKNOWN" })];
    const score = computeScore([], allFailed);
    expect(score.value).toBe(100);
    expect(score.coverage).toBe(0);
  });

  it("carries the coverage value through unchanged", () => {
    const evaluations = [
      makeEvaluation({ status: "EVALUATED" }),
      makeEvaluation({ status: "FAILED" }),
      makeEvaluation({ status: "NOT_APPLICABLE" }),
      makeEvaluation({ status: "UNKNOWN" })
    ];
    const score = computeScore([], evaluations);
    expect(score.coverage).toBe(computeCoverage(evaluations));
    expect(score.coverage).toBe(0.5);
  });
});

describe("computeCoverage", () => {
  it("is 100% when everything evaluates or is not applicable", () => {
    const evaluations = [makeEvaluation({ status: "EVALUATED" }), makeEvaluation({ status: "NOT_APPLICABLE" })];
    expect(computeCoverage(evaluations)).toBe(1);
  });

  it("is 0% when everything fails", () => {
    const evaluations = [makeEvaluation({ status: "FAILED" }), makeEvaluation({ status: "UNKNOWN" })];
    expect(computeCoverage(evaluations)).toBe(0);
  });

  it("handles an empty ruleset without dividing by zero", () => {
    expect(computeCoverage([])).toBe(0);
  });

  describe("monotonicity invariant (spec #24): coverage must never increase when a check gets WORSE", () => {
    const STATUSES = ["EVALUATED", "PARTIAL", "NOT_APPLICABLE", "FAILED", "UNKNOWN"] as const;
    const COVERED = new Set(["EVALUATED", "PARTIAL", "NOT_APPLICABLE"]);

    it("downgrading any single evaluation from a covered status to FAILED/UNKNOWN never increases coverage", () => {
      for (const baseline of STATUSES) {
        for (const worse of ["FAILED", "UNKNOWN"] as const) {
          const before = [makeEvaluation({ status: baseline }), makeEvaluation({ status: "EVALUATED" })];
          const after = [makeEvaluation({ status: worse }), makeEvaluation({ status: "EVALUATED" })];
          expect(computeCoverage(after)).toBeLessThanOrEqual(computeCoverage(before));
        }
      }
    });

    it("upgrading a FAILED/UNKNOWN evaluation to any covered status never decreases coverage", () => {
      for (const worse of ["FAILED", "UNKNOWN"] as const) {
        for (const better of STATUSES) {
          if (!COVERED.has(better)) continue;
          const before = [makeEvaluation({ status: worse }), makeEvaluation({ status: "EVALUATED" })];
          const after = [makeEvaluation({ status: better }), makeEvaluation({ status: "EVALUATED" })];
          expect(computeCoverage(after)).toBeGreaterThanOrEqual(computeCoverage(before));
        }
      }
    });

    it("adding one more FAILED evaluation to an otherwise-fully-covered set strictly lowers coverage below 1", () => {
      const fullyCovered = [makeEvaluation({ status: "EVALUATED" }), makeEvaluation({ status: "NOT_APPLICABLE" })];
      expect(computeCoverage(fullyCovered)).toBe(1);
      const withOneFailure = [...fullyCovered, makeEvaluation({ status: "FAILED" })];
      expect(computeCoverage(withOneFailure)).toBeLessThan(1);
    });

    it("PARTIAL counts as covered exactly like EVALUATED - a rule that did SOME work is not penalized as if it did none", () => {
      const allEvaluated = [makeEvaluation({ status: "EVALUATED" }), makeEvaluation({ status: "EVALUATED" })];
      const onePartial = [makeEvaluation({ status: "PARTIAL" }), makeEvaluation({ status: "EVALUATED" })];
      expect(computeCoverage(onePartial)).toBe(computeCoverage(allEvaluated));
    });
  });
});
