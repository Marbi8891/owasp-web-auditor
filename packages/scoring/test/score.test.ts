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
});
