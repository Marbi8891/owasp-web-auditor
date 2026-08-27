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

/**
 * Coarse grouping used for reporting and scoring breakdowns. "DNS" added in
 * V1.4.1 for DNS-posture rules (e.g. CAA presence) - a genuine new category,
 * not a repurposing of "TLS" (which remains specifically about the
 * certificate/protocol layer). An additive change to this union is
 * non-breaking for JSON consumers (a new possible string value); nothing in
 * this codebase switches over `SecurityCategory` exhaustively (verified by
 * search before adding "DNS").
 */
export type SecurityCategory = "TRANSPORT" | "TLS" | "HEADERS" | "DNS";

/** Where a finding's identity is anchored, for fingerprinting and display. */
export type FindingScopeKind = "ORIGIN" | "HOST" | "CERTIFICATE" | "HEADER";
