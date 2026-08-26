/**
 * Normalized representation of a scan target, after URL parsing and
 * normalization (see scanner-core/target/normalize.ts) but BEFORE any
 * network I/O or safety validation.
 */
export type ScanTarget = {
  /** Raw string exactly as provided by the caller (CLI flag, API argument). */
  input: string;
  /** Normalized origin: `${protocol}//${hostname}${port === defaultPort ? "" : ":" + port}` */
  origin: string;
  protocol: "http:" | "https:";
  /** Lowercased hostname. IPv6 literals are stored WITHOUT brackets. */
  hostname: string;
  port: number;
};
