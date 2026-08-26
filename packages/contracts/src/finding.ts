import type { Confidence, SecurityCategory, Severity } from "./enums.js";
import type { Evidence } from "./evidence.js";
import type { FindingScope } from "./scope.js";

export type Remediation = {
  summary: string;
  steps?: string[];
};

export type Finding = {
  ruleId: string;
  ruleVersion: number;

  /** Stable identity hash. See scanner-core/observations/fingerprint.ts for derivation rules. */
  fingerprint: string;

  title: string;
  category: SecurityCategory;
  severity: Severity;
  confidence: Confidence;
  scope: FindingScope;
  evidence: Evidence;

  technicalImpact: string;
  businessExplanation: string;
  remediation: Remediation;
  references: string[];
};
