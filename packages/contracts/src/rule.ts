import type { EvaluationStatus, SecurityCategory, Severity } from "./enums.js";
import type { SafeScannerError } from "./evaluation.js";
import type { Finding, Remediation } from "./finding.js";
import type { ScanObservations } from "./observation.js";
import type { ScanTarget } from "./target.js";

/** Everything a rule is allowed to look at. Deliberately narrow. */
export type RuleContext = {
  target: ScanTarget;
  observations: ScanObservations;
};

export type RuleResult = {
  status: EvaluationStatus;
  findings: Finding[];
  error?: SafeScannerError;
};

/**
 * A single, self-contained security check.
 * Rules are pure functions of (target, observations) -> RuleResult.
 * They must never perform network I/O themselves.
 */
export type SecurityRule = {
  id: string;
  version: number;
  category: SecurityCategory;
  title: string;
  /** Base/default severity used for documentation; individual findings set their own severity explicitly. */
  severity: Severity;
  description: string;
  technicalImpact: string;
  businessExplanation: string;
  remediation: Remediation;
  references: string[];
  evaluate(context: RuleContext): RuleResult;
};
