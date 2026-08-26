import type { CookieObservation, SameSiteAttribute } from "@owasp-web-auditor/contracts";

const RECOGNIZED_SAME_SITE = new Set(["strict", "lax", "none"]);

function toSameSite(raw: string): SameSiteAttribute {
  const lower = raw.toLowerCase();
  if (lower === "strict") return "Strict";
  if (lower === "lax") return "Lax";
  return "None";
}

/**
 * Parses ONE raw `Set-Cookie` header value into a structural observation.
 * Deliberately never reads or stores the cookie's value - see
 * CookieObservation's own doc comment. Never throws: a malformed cookie
 * string (no `=`, empty, garbage attributes) still produces a best-effort
 * observation rather than crashing acquisition over one bad header - see
 * fuzz-cookies.test.ts.
 */
function parseOneSetCookie(raw: string): CookieObservation {
  const parts = raw.split(";").map((p) => p.trim());
  const nameValue = parts[0] ?? "";
  const eqIndex = nameValue.indexOf("=");
  // A cookie with no "=" at all is malformed per RFC 6265, but we still
  // want a name to anchor a finding to - use the whole (trimmed) token.
  const name = eqIndex === -1 ? nameValue : nameValue.slice(0, eqIndex);

  let secure = false;
  let httpOnly = false;
  let sameSite: SameSiteAttribute | undefined;
  let sameSiteRaw: string | undefined;
  let domain: string | undefined;
  let path: string | undefined;

  for (const attr of parts.slice(1)) {
    if (attr.length === 0) continue;
    const eq = attr.indexOf("=");
    const attrName = (eq === -1 ? attr : attr.slice(0, eq)).trim().toLowerCase();
    const attrValue = eq === -1 ? undefined : attr.slice(eq + 1).trim();

    switch (attrName) {
      case "secure":
        secure = true;
        break;
      case "httponly":
        httpOnly = true;
        break;
      case "samesite":
        if (attrValue !== undefined) {
          if (RECOGNIZED_SAME_SITE.has(attrValue.toLowerCase())) {
            sameSite = toSameSite(attrValue);
          } else {
            sameSiteRaw = attrValue;
          }
        }
        break;
      case "domain":
        if (attrValue !== undefined && attrValue.length > 0) domain = attrValue;
        break;
      case "path":
        if (attrValue !== undefined && attrValue.length > 0) path = attrValue;
        break;
      default:
        // Expires, Max-Age, and any unrecognized/future attribute are not
        // security-relevant to this rule and are deliberately ignored.
        break;
    }
  }

  return {
    name,
    secure,
    httpOnly,
    ...(sameSite !== undefined ? { sameSite } : {}),
    ...(sameSiteRaw !== undefined ? { sameSiteRaw } : {}),
    ...(domain !== undefined ? { domain } : {}),
    ...(path !== undefined ? { path } : {}),
    hasHostPrefix: name.startsWith("__Host-"),
    hasSecurePrefix: name.startsWith("__Secure-")
  };
}

/**
 * Extracts structural cookie observations from a raw Node header set. Must
 * be called BEFORE redactHeaders() strips `set-cookie` out of the headers
 * object that ends up in HttpObservation.headers (see http/fetch.ts) -
 * this is the one piece of that header this scanner keeps, and only ever
 * the structural attributes, never the value.
 */
export function parseCookieObservations(headers: Record<string, string | string[] | undefined>): CookieObservation[] {
  const raw = headers["set-cookie"];
  if (raw === undefined) return [];
  const entries = Array.isArray(raw) ? raw : [raw];
  return entries.filter((e) => e.length > 0).map(parseOneSetCookie);
}
