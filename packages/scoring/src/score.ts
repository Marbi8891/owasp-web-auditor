import type { CheckEvaluation, Finding, ScorePenaltyEntry, SecurityScore } from "@owasp-web-auditor/contracts";
import { computeCoverage } from "./coverage.js";
import { BASE_PENALTY, SCORING_VERSION, STARTING_SCORE } from "./penalties.js";

/**
 * Deterministic, explainable scoring (spec #30/#33). Given the same
 * findings, this ALWAYS returns the same score - no randomness, no
 * external calls, no hidden state.
 */
export function computeScore(findings: Finding[], evaluations: CheckEvaluation[]): SecurityScore {
  const penalties: ScorePenaltyEntry[] = findings.map((finding) => {
    const basePenalty = BASE_PENALTY[finding.severity];
    const effectivePenalty = finding.confidence === "LOW" ? 0 : basePenalty;
    return {
      ruleId: finding.ruleId,
      fingerprint: finding.fingerprint,
      severity: finding.severity,
      confidence: finding.confidence,
      basePenalty,
      effectivePenalty
    };
  });

  const totalPenalty = penalties.reduce((sum, p) => sum + p.effectivePenalty, 0);
  const value = Math.max(0, Math.min(STARTING_SCORE, STARTING_SCORE - totalPenalty));
  const ignoredLowConfidenceFindings = findings.filter((f) => f.confidence === "LOW").length;

  return {
    value,
    startingScore: STARTING_SCORE,
    coverage: computeCoverage(evaluations),
    penalties,
    ignoredLowConfidenceFindings,
    scoringVersion: SCORING_VERSION
  };
}
