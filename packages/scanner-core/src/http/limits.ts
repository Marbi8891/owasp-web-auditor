/** Centralized network limits. Never let acquisition code invent its own timeout/size numbers. */
export type NetworkLimits = {
  connectTimeoutMs: number;
  readTimeoutMs: number;
  totalTimeoutMs: number;
  dnsTimeoutMs: number;
  maxRedirects: number;
  maxResponseBytes: number;
};

export const DEFAULT_LIMITS: NetworkLimits = {
  connectTimeoutMs: 5_000,
  readTimeoutMs: 10_000,
  totalTimeoutMs: 20_000,
  dnsTimeoutMs: 5_000,
  maxRedirects: 5,
  maxResponseBytes: 2 * 1024 * 1024 // 2 MiB
};

/** Honest, identifiable User-Agent (spec #12) - never impersonates a browser or a crawler bot. */
export const USER_AGENT = "OWASP-Web-Auditor/0.1 (+https://github.com/owasp-web-auditor/scanner)";
