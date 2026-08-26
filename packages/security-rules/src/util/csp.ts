/**
 * A narrow, intentionally-partial Content-Security-Policy directive parser -
 * NOT a full CSP grammar implementation, the same design choice already
 * made for frame.ts's frame-ancestors regex and hsts.ts's max-age regex
 * (see docs/SCANNER.md's "Rule-level parsing notes"). It answers exactly
 * the questions WEB-CSP-002/WEB-CSP-003 need answered, and is fuzz-tested
 * (fuzz-csp.test.ts) to never throw or hang on arbitrary/adversarial input.
 *
 * Known, deliberate limitations (documented, not hidden):
 * - A response with genuinely MULTIPLE Content-Security-Policy headers is
 *   supposed to have each policy enforced independently (the browser
 *   intersects them) - but Node comma-joins duplicate header values into a
 *   single string before this code ever sees it (see header-dedup.test.ts),
 *   which is not valid CSP syntax for multiple policies. This parser does
 *   not attempt to recover the original multiple-policy intent; it parses
 *   whatever single string it is given, same as the existing WEB-CSP-001.
 * - Per the CSP spec, when a directive name is repeated within ONE policy,
 *   only the FIRST occurrence is honored and the rest are ignored. This
 *   parser implements that rule.
 * - Keyword-source tokens ('self', 'unsafe-inline', 'unsafe-eval', 'none',
 *   'strict-dynamic', nonce-/hash-sources) are matched with an EXACT,
 *   case-sensitive comparison, because that is what the CSP spec itself
 *   requires browsers to do - a miscased token (e.g. 'Unsafe-Inline') is
 *   not honored by any real browser, so treating it as the dangerous
 *   keyword would be a false positive, not a defensible finding.
 */

export type CspDirectives = Map<string, string[]>;

export function parseCspDirectives(value: string): CspDirectives {
  const directives: CspDirectives = new Map();
  if (typeof value !== "string") return directives;

  for (const rawDirective of value.split(";")) {
    const trimmed = rawDirective.trim();
    if (trimmed.length === 0) continue;

    const tokens = trimmed.split(/\s+/).filter((t) => t.length > 0);
    const name = tokens[0];
    if (!name) continue;
    const normalizedName = name.toLowerCase();

    // First occurrence wins (CSP spec: subsequent duplicates in the same
    // policy are ignored, not merged and not overriding).
    if (directives.has(normalizedName)) continue;

    directives.set(normalizedName, tokens.slice(1));
  }

  return directives;
}

/**
 * The FETCH directives (script-src, object-src, and friends) fall back to
 * default-src when not explicitly declared. base-uri and form-action are
 * NOT fetch directives and have no such fallback - callers must not pass a
 * fallback name for those.
 */
export function effectiveSources(directives: CspDirectives, primary: string, fallback?: string): string[] | undefined {
  if (directives.has(primary)) return directives.get(primary);
  if (fallback && directives.has(fallback)) return directives.get(fallback);
  return undefined;
}

export function hasExactToken(tokens: string[], token: string): boolean {
  return tokens.includes(token);
}

export function hasBareWildcard(tokens: string[]): boolean {
  return tokens.includes("*");
}

export function hasNonceOrHashSource(tokens: string[]): boolean {
  return tokens.some((t) => /^'nonce-/.test(t) || /^'sha(256|384|512)-/.test(t));
}
