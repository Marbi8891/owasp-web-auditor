import type { IncomingHttpHeaders } from "node:http";

/**
 * Headers that must NEVER be exposed in an observation, evidence blob, or
 * log line (spec #29/#38). Cookies are not needed for any V1 check, so they
 * are dropped entirely rather than merely masked.
 *
 * Deliberately an exact-name allowlist-of-things-to-drop, not a regex over
 * header VALUES or a broad substring match on header NAMES (spec #38:
 * "prioritize structural data over indiscriminate removal"). A substring
 * match on e.g. "auth" would also catch `WWW-Authenticate` /
 * `Proxy-Authenticate` - real, common RESPONSE headers that describe an
 * auth CHALLENGE mechanism (e.g. `Basic realm="..."`), not a credential
 * itself - dropping those would throw away legitimate, potentially
 * security-relevant evidence (e.g. "this endpoint requires Basic Auth over
 * plain HTTP") for no privacy benefit, so they are deliberately NOT in this
 * list. Each name below IS a genuine, specific credential/token carrier
 * seen in real deployments.
 */
const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-access-token",
  "x-session-token",
  "x-refresh-token",
  "x-forwarded-authorization" // some proxies forward the original Authorization header under this name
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
