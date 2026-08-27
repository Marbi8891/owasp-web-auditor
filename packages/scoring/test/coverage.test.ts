import { describe, expect, it } from "vitest";
import type { CheckEvaluation } from "@owasp-web-auditor/contracts";
import { computeCoverage } from "../src/coverage.js";

function evals(statuses: CheckEvaluation["status"][]): CheckEvaluation[] {
  return statuses.map((status) => ({ ruleId: "TEST-000", ruleVersion: 1, status }));
}

describe("computeCoverage", () => {
  it("is 0 for an empty evaluation list", () => {
    expect(computeCoverage([])).toBe(0);
  });

  it("counts EVALUATED, PARTIAL, and NOT_APPLICABLE as covered when at least one genuine evaluation exists", () => {
    expect(computeCoverage(evals(["EVALUATED", "NOT_APPLICABLE", "FAILED", "UNKNOWN"]))).toBe(0.5);
  });

  it("is 1 when every check is EVALUATED", () => {
    expect(computeCoverage(evals(["EVALUATED", "EVALUATED"]))).toBe(1);
  });

  /**
   * REGRESSION (found during V1.4.1, DNS-CAA-001): before this guard existed,
   * a scan where the ONLY "covered" result was a target-shape-only
   * NOT_APPLICABLE (decided from `target.hostname` syntax alone, with zero
   * actual acquisition attempted anywhere) reported nonzero coverage and a
   * bare numeric score - exactly the "looks like something was checked when
   * NOTHING was" outcome spec #25's zero-coverage safeguard exists to
   * prevent. This is the scenario a fully-blocked scan against a bare IP
   * literal target produces: every acquisition-dependent rule is
   * FAILED/UNKNOWN, and DNS-CAA-001 alone is NOT_APPLICABLE (a bare IP can
   * never have a CAA record - a fact independent of whether acquisition
   * succeeded). See scan.ts's `deriveScanStatus` for the matching guard.
   */
  it("REGRESSION GUARD: stays 0 when the only 'covered' results are NOT_APPLICABLE and nothing was genuinely evaluated", () => {
    expect(computeCoverage(evals(["NOT_APPLICABLE", "FAILED", "FAILED", "UNKNOWN"]))).toBe(0);
  });

  it("REGRESSION GUARD: an all-NOT_APPLICABLE list (no FAILED either) still reports 0 without a genuine evaluation", () => {
    expect(computeCoverage(evals(["NOT_APPLICABLE", "NOT_APPLICABLE"]))).toBe(0);
  });

  it("a single PARTIAL evaluation is enough to let a co-occurring NOT_APPLICABLE count toward coverage", () => {
    expect(computeCoverage(evals(["PARTIAL", "NOT_APPLICABLE", "FAILED"]))).toBeCloseTo(2 / 3);
  });
});
