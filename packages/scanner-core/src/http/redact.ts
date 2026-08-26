import type { IncomingHttpHeaders } from "node:http";

/**
 * Headers that must NEVER be exposed in an observation, evidence blob, or
 * log line (spec #29). Cookies are not needed for any V1 check, so they are
 * dropped entirely rather than merely masked.
 */
const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token"
]);

export function redactHeaders(headers: IncomingHttpHeaders): Record<string, string | string[]> {
  const result: Record<string, string | string[]> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    const lower = key.toLowerCase();
    if (SENSITIVE_HEADER_NAMES.has(lower)) continue;
    result[lower] = value;
  }
  return result;
}
