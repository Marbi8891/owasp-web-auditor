/**
 * Observations are FACTS collected during acquisition. They never encode
 * risk judgment - that is the exclusive job of the rule engine.
 */

export type RedirectObservation = {
  fromUrl: string;
  toUrl: string;
  statusCode: number;
};

/** A recognized `SameSite` cookie attribute value (RFC 6265bis). */
export type SameSiteAttribute = "Strict" | "Lax" | "None";

/**
 * Structural facts about ONE `Set-Cookie` header. The cookie's VALUE is
 * NEVER captured, in any form - not masked, not hashed, not truncated -
 * since it may carry a session identifier or other sensitive token. Only
 * the name and declared attributes (which are not secret - they describe
 * policy, not identity) are observed. See docs/DATA_HANDLING.md.
 */
export type CookieObservation = {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  /** Recognized SameSite value, only when present and spelled correctly. */
  sameSite?: SameSiteAttribute;
  /**
   * The raw SameSite token as sent, kept ONLY when it does NOT match a
   * recognized value (e.g. a typo like "Laxx") - evidence that an attribute
   * was attempted, never treated as if it were the recognized value.
   */
  sameSiteRaw?: string;
  domain?: string;
  path?: string;
  /** Name starts with the exact, case-sensitive "__Host-" prefix (RFC 6265bis). */
  hasHostPrefix: boolean;
  /** Name starts with the exact, case-sensitive "__Secure-" prefix (RFC 6265bis). */
  hasSecurePrefix: boolean;
};

/** Raw HTTP acquisition result. Pure data - no interpretation. */
export type HttpObservation = {
  requestedUrl: string;
  finalUrl: string;
  statusCode: number;
  /** Lowercased header names. Secret-bearing headers are redacted upstream (see http/redact.ts). */
  headers: Record<string, string | string[]>;
  /**
   * Structural cookie observations for every `Set-Cookie` header on this
   * response - captured BEFORE `Set-Cookie` is redacted out of `headers`
   * above, since this is the one piece of that header worth keeping (never
   * the value - see CookieObservation). Empty array means "the response
   * was observed and set zero cookies", a real, meaningful conclusion -
   * NOT "cookies were not checked" (that case is `http` being undefined
   * entirely).
   */
  cookies: CookieObservation[];
  redirects: RedirectObservation[];
  finalProtocol: "http:" | "https:";
};

/**
 * The two identifiable public-key algorithm families this scanner can grade
 * a key size against. Anything else (e.g. Ed25519/Ed448, or a key whose
 * algorithm-identifying fields Node did not surface) is deliberately left
 * as "unknown" rather than guessed - see TLS-KEY-001's own doc comment.
 */
export type TlsKeyType = "RSA" | "EC" | "unknown";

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
  /**
   * The negotiated TLS protocol version (e.g. "TLSv1.3", "TLSv1.2"), from
   * the already-established socket - no second connection, no changed
   * connect() options (V1.3.1). Under this scanner's own current client
   * settings (no explicit `minVersion`), Node itself already refuses to
   * negotiate below TLSv1.2, so this will read TLSv1.2 or TLSv1.3 for
   * every real-world successful scan today - captured for completeness and
   * to future-proof the contract, not yet graded by any rule (see
   * docs/BACKLOG.md's "TLS protocol-version weak detection" entry for why).
   */
  protocol?: string;
  /** The negotiated cipher's OpenSSL name, e.g. "ECDHE-RSA-AES128-GCM-SHA256". */
  cipherName?: string;
  /** The negotiated cipher's IANA standard name, e.g. "TLS_AES_128_GCM_SHA256", when Node exposes one. */
  cipherStandardName?: string;
  /** The ALPN protocol negotiated (e.g. "h2", "http/1.1"), when the client offered ALPN and the server selected one. Observed only - not graded by any rule (no defensible good/bad signal; see docs/BACKLOG.md). */
  alpnProtocol?: string;
  /** RSA or EC, when Node's certificate fields let this scanner identify it with confidence; "unknown" otherwise (never guessed). */
  keyType?: TlsKeyType;
  /** Key size in bits, for RSA or EC keys only (paired with `keyType`). */
  keyBits?: number;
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
