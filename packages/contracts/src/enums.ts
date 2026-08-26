/**
 * Shared literal-union "enums" for the scanner. Plain string unions are used
 * instead of TypeScript `enum` so the values serialize predictably to JSON
 * and are trivially comparable.
 */

/** Severity of a security finding. Kept conservative on purpose (see docs/SECURITY_MODEL.md). */
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** How confident the rule engine is in a given finding. */
export type Confidence = "HIGH" | "MEDIUM" | "LOW";

/**
 * Outcome of attempting to evaluate a single check.
 * NEVER conflate FAILED/UNKNOWN with "control absent" - see invariant in docs/SECURITY_MODEL.md.
 */
export type EvaluationStatus =
  | "EVALUATED"
  | "PARTIAL"
  | "FAILED"
  | "UNKNOWN"
  | "NOT_APPLICABLE";

/** Overall status of a completed scan run. */
export type ScanStatus = "COMPLETED" | "PARTIAL" | "FAILED";

/** Coarse grouping used for reporting and scoring breakdowns. */
export type SecurityCategory = "TRANSPORT" | "TLS" | "HEADERS";

/** Where a finding's identity is anchored, for fingerprinting and display. */
export type FindingScopeKind = "ORIGIN" | "HOST" | "CERTIFICATE" | "HEADER";
