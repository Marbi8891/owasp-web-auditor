/**
 * Observations are FACTS collected during acquisition. They never encode
 * risk judgment - that is the exclusive job of the rule engine.
 */

export type RedirectObservation = {
  fromUrl: string;
  toUrl: string;
  statusCode: number;
};

/** Raw HTTP acquisition result. Pure data - no interpretation. */
export type HttpObservation = {
  requestedUrl: string;
  finalUrl: string;
  statusCode: number;
  /** Lowercased header names. Secret-bearing headers are redacted upstream (see http/redact.ts). */
  headers: Record<string, string | string[]>;
  redirects: RedirectObservation[];
  finalProtocol: "http:" | "https:";
};

/** TLS certificate facts for the final HTTPS connection, when applicable. */
export type TlsCertificateObservation = {
  present: boolean;
  validFrom?: string;
  validUntil?: string;
  hostnameMatch?: boolean;
  issuer?: string;
  subject?: string;
  daysUntilExpiration?: number;
  /** True when the chain failed standard verification (self-signed, expired, hostname mismatch, etc). */
  authorized?: boolean;
  authorizationError?: string;
};

/** Safe-to-serialize acquisition failure, kept alongside observations so rules can tell
 * "we tried and it failed" (EvaluationStatus.FAILED/UNKNOWN) apart from
 * "this check does not apply" (EvaluationStatus.NOT_APPLICABLE). */
export type AcquisitionError = {
  code: string;
  message: string;
};

/**
 * The full bag of observations available to rule evaluation for one scan.
 * `http` / `tls` are optional because acquisition may partially fail
 * (see EvaluationStatus.PARTIAL/FAILED/UNKNOWN handling).
 */
export type ScanObservations = {
  /** Acquisition of the normalized target itself (its declared scheme), following redirects. */
  http?: HttpObservation;
  httpError?: AcquisitionError;
  /**
   * Dedicated plain-HTTP entry-point probe (port 80 semantics) used exclusively by
   * WEB-HTTPS-001. Equal to `http` when the target's own scheme is already http:.
   */
  httpProbe?: HttpObservation;
  httpProbeError?: AcquisitionError;
  tls?: TlsCertificateObservation;
  tlsError?: AcquisitionError;
};
