import type { CheckEvaluation } from "@owasp-web-auditor/contracts";

/**
 * Fraction (0..1) of the expected ruleset that could actually be assessed.
 * EVALUATED, PARTIAL, and NOT_APPLICABLE all count as "covered": in each of
 * those cases the scanner successfully reached a conclusion about that
 * check (including the legitimate conclusion "this check does not apply
 * here"). Only FAILED/UNKNOWN - genuine acquisition failures - reduce
 * coverage, because those represent checks we simply could not assess.
 */
export function computeCoverage(evaluations: CheckEvaluation[]): number {
  if (evaluations.length === 0) return 0;
  const covered = evaluations.filter(
    (e) => e.status === "EVALUATED" || e.status === "PARTIAL" || e.status === "NOT_APPLICABLE"
  ).length;
  return covered / evaluations.length;
}
