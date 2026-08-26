import type { ScanStatus } from "./enums.js";
import type { CheckEvaluation } from "./evaluation.js";
import type { Finding } from "./finding.js";
import type { SecurityScore } from "./score.js";
import type { ScanTarget } from "./target.js";

export type ScanResult = {
  target: ScanTarget;

  startedAt: string;
  completedAt: string;

  status: ScanStatus;

  scannerVersion: string;
  rulesetVersion: string;
  scoringVersion: string;

  evaluations: CheckEvaluation[];
  findings: Finding[];
  score: SecurityScore;
};
