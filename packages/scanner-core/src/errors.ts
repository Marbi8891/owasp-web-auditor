import type { SafeScannerError } from "@owasp-web-auditor/contracts";

/** Base class for all scanner-core errors. Always safe to log/serialize (see toSafeError). */
export class ScannerError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ScannerError";
    this.code = code;
  }
}

/** The provided input could not be parsed into a well-formed http(s) target. */
export class InvalidTargetError extends ScannerError {
  constructor(message: string) {
    super("INVALID_TARGET", message);
    this.name = "InvalidTargetError";
  }
}

/**
 * Raised whenever the safe target policy blocks a connection - initial target,
 * DNS resolution result, or a redirect hop. This is a SECURITY control, not a
 * mere validation nicety: it must always short-circuit acquisition.
 */
export class BlockedTargetError extends ScannerError {
  constructor(message: string) {
    super("BLOCKED_TARGET", message);
    this.name = "BlockedTargetError";
  }
}

/** Network-level failure (timeout, connection refused, TLS handshake failure, DNS failure, etc). */
export class NetworkAcquisitionError extends ScannerError {
  constructor(message: string) {
    super("NETWORK_ACQUISITION_FAILED", message);
    this.name = "NetworkAcquisitionError";
  }
}

/** Response exceeded a configured network limit (bytes, redirects). */
export class LimitExceededError extends ScannerError {
  constructor(message: string) {
    super("LIMIT_EXCEEDED", message);
    this.name = "LimitExceededError";
  }
}

/** Converts any thrown error into a SafeScannerError, never leaking stack traces or internals. */
export function toSafeError(err: unknown): SafeScannerError {
  if (err instanceof ScannerError) {
    return { code: err.code, message: err.message };
  }
  if (err instanceof Error) {
    return { code: "UNKNOWN_ERROR", message: err.message };
  }
  return { code: "UNKNOWN_ERROR", message: "An unknown error occurred." };
}
