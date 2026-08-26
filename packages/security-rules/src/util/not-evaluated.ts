import type { AcquisitionError, RuleResult } from "@owasp-web-auditor/contracts";

/**
 * Standard result for "the observation this rule needs was never acquired".
 * Per the core invariant (spec #18): a failed/unavailable check must NEVER
 * be reported as "control absent" - it produces zero findings and an
 * honest FAILED/UNKNOWN status instead.
 */
export function acquisitionFailureResult(error: AcquisitionError | undefined): RuleResult {
  return {
    status: error ? "FAILED" : "UNKNOWN",
    findings: [],
    ...(error ? { error: { code: error.code, message: error.message } } : {})
  };
}

export function notApplicableResult(): RuleResult {
  return { status: "NOT_APPLICABLE", findings: [] };
}
