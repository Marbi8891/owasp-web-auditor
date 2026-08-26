import type { CookieObservation, Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-COOKIES-001";
const RULE_VERSION = 1;

/**
 * Rule-quality-bar answers (spec's own "don't add a rule until you can
 * answer these" gate):
 *
 * - What exactly is observed? The structural attributes of every
 *   `Set-Cookie` header on the FINAL response of this scan (Secure,
 *   HttpOnly, SameSite, name prefix) - never the cookie's value.
 * - What does failure prove? That a specific, named cookie is missing a
 *   specific, named hardening attribute.
 * - What does failure NOT prove? That the cookie in question carries a
 *   session identifier or any other sensitive value - the value is never
 *   observed, so this rule cannot and does not claim to know a cookie's
 *   purpose or sensitivity. This is why every severity below is
 *   deliberately capped at MEDIUM: a non-sensitive cookie (e.g. a UI
 *   preference, an A/B bucket) missing an attribute is a real but modest
 *   hardening gap, and this rule has no way to distinguish it from a
 *   session cookie - so it never assigns session-cookie-level severity to
 *   ANY cookie, rather than guessing wrong in either direction.
 * - What severity is defensible? MEDIUM at most (missing Secure on an
 *   HTTPS response, or the spec-violating SameSite=None-without-Secure
 *   combination); LOW for missing HttpOnly or a missing SameSite
 *   declaration entirely, since many legitimate cookies are intentionally
 *   script-readable or rely on modern browsers' Lax-by-default behavior.
 * - What confidence is defensible? HIGH for every finding here - each one
 *   is a direct, unambiguous read of an attribute that either is or isn't
 *   present. There is no inference involved in the STRUCTURAL claim, only
 *   in how much it matters (handled via severity, not confidence).
 * - What false positives exist? A cookie intentionally left
 *   script-readable (missing HttpOnly by design) will still be flagged at
 *   LOW severity - this is a known, accepted trade-off (spec #11: prefer
 *   low false positive RATE over more findings, but a LOW-severity,
 *   HIGH-confidence, structurally-true observation is not a false
 *   positive in the sense this project cares about; it is disclosed
 *   evidence a reviewer can dismiss per-cookie based on context this
 *   scanner doesn't have).
 * - How is remediation verified? Re-scan and confirm the specific
 *   attribute is now present on the named cookie.
 */

function buildFinding(
  origin: string,
  cookie: CookieObservation,
  discriminator: string,
  severity: "MEDIUM" | "LOW",
  title: string,
  technicalImpact: string,
  remediationSummary: string
): Finding {
  const scope = { kind: "HEADER" as const, origin, header: "set-cookie" };
  return {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, `${cookie.name}:${discriminator}`),
    title: `${title} (cookie "${cookie.name}")`,
    category: "HEADERS",
    severity,
    confidence: "HIGH",
    scope,
    evidence: {
      cookieName: cookie.name,
      secure: cookie.secure,
      httpOnly: cookie.httpOnly,
      sameSite: cookie.sameSite ?? null,
      sameSiteRaw: cookie.sameSiteRaw ?? null,
      hasHostPrefix: cookie.hasHostPrefix,
      hasSecurePrefix: cookie.hasSecurePrefix
    },
    technicalImpact,
    businessExplanation:
      "This rule observes only the cookie's declared attributes, never its value, so it cannot know whether " +
      "this specific cookie carries a session identifier or something inconsequential. Severity is capped " +
      "conservatively for exactly that reason - treat this as a hardening gap to review in context, not a " +
      "confirmed session-hijacking vulnerability.",
    remediation: { summary: remediationSummary },
    references: [
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite"
    ]
  };
}

function evaluateCookie(origin: string, cookie: CookieObservation, isHttps: boolean): Finding[] {
  const findings: Finding[] = [];

  if (isHttps && !cookie.secure) {
    findings.push(
      buildFinding(
        origin,
        cookie,
        "missing-secure",
        "MEDIUM",
        "Cookie set without the Secure attribute",
        "Without Secure, this cookie can be sent over a plain-HTTP connection (e.g. after a protocol " +
          "downgrade or from a stray http:// link), exposing it to interception on the network path even " +
          "though this site serves HTTPS.",
        "Add the Secure attribute to this cookie."
      )
    );
  }

  if (isHttps && cookie.sameSite === "None" && !cookie.secure) {
    // Distinct from plain missing-Secure: this is a specifically
    // spec-violating combination (browsers reject SameSite=None without
    // Secure outright), not just "could be stronger".
    findings.push(
      buildFinding(
        origin,
        cookie,
        "samesite-none-insecure",
        "MEDIUM",
        "Cookie uses SameSite=None without Secure",
        "SameSite=None without Secure is rejected by modern browsers (the cookie is dropped entirely), " +
          "and on older browsers that don't enforce this pairing, it is sent cross-site over any protocol.",
        "Add Secure whenever SameSite=None is used, or use a stricter SameSite value if cross-site delivery isn't required."
      )
    );
  }

  if (!cookie.httpOnly) {
    findings.push(
      buildFinding(
        origin,
        cookie,
        "missing-httponly",
        "LOW",
        "Cookie set without the HttpOnly attribute",
        "Without HttpOnly, any script running on the page (including one injected via an unrelated XSS bug) " +
          "can read this cookie via document.cookie.",
        "Add HttpOnly, unless this cookie is intentionally read by client-side JavaScript."
      )
    );
  }

  if (cookie.sameSite === undefined) {
    findings.push(
      buildFinding(
        origin,
        cookie,
        "missing-samesite",
        "LOW",
        "Cookie set without a SameSite attribute",
        "Without an explicit SameSite attribute, cookie-delivery behavior on cross-site requests depends on " +
          "the browser's own default (most modern browsers default to Lax, but this isn't universal, and a " +
          "typo'd value - see sameSiteRaw in evidence, when present - falls back the same way as if omitted).",
        "Add an explicit SameSite=Lax (or Strict, for cookies never needed cross-site)."
      )
    );
  }

  return findings;
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const isHttps = observations.http.finalProtocol === "https:";
  const findings = observations.http.cookies.flatMap((cookie) => evaluateCookie(origin, cookie, isHttps));

  return { status: "EVALUATED", findings };
}

export const cookieSecurityRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Cookie set without recommended security attributes",
  severity: "LOW",
  description:
    "Flags individual cookies (by name) missing Secure, HttpOnly, or a SameSite declaration, or combining " +
    "SameSite=None without Secure. Never inspects cookie values.",
  technicalImpact: "A cookie missing hardening attributes may be exposed to interception, script access, or cross-site delivery.",
  businessExplanation:
    "Cookie attributes are the browser-enforced controls against several common cookie-theft and CSRF-adjacent " +
    "scenarios; this rule cannot know which cookies are sensitive, so severity is capped conservatively for all of them.",
  remediation: { summary: "Set Secure, HttpOnly, and an explicit SameSite value on every cookie that doesn't have one." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"],
  evaluate
};
