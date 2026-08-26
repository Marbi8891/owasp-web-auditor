/**
 * FindingScope anchors a finding's identity. It must be normalized
 * (lowercased hostname/origin, no trailing slash, canonical header name)
 * BEFORE being used to compute a fingerprint - see fingerprint.ts.
 */
export type FindingScope =
  | { kind: "ORIGIN"; origin: string }
  | { kind: "HOST"; hostname: string }
  | { kind: "CERTIFICATE"; hostname: string }
  | { kind: "HEADER"; origin: string; header: string };
