import type { Confidence, Severity } from "./enums.js";

export type ScorePenaltyEntry = {
  ruleId: string;
  fingerprint: string;
  severity: Severity;
  confidence: Confidence;
  basePenalty: number;
  effectivePenalty: number;
};

/** Fully transparent scoring breakdown - never a black box (see spec #33). */
export type SecurityScore = {
  /** 0-100, clamped. */
  value: number;
  startingScore: number;
  /** 0-1 fraction of expected checks that reached EVALUATED or PARTIAL. */
  coverage: number;
  penalties: ScorePenaltyEntry[];
  /** Findings with confidence=LOW are shown but never penalized; counted here. */
  ignoredLowConfidenceFindings: number;
  scoringVersion: number;
};
