import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult, notApplicableResult } from "../util/not-evaluated.js";
import { effectiveSources, hasBareWildcard, hasExactToken, hasNonceOrHashSource, parseCspDirectives } from "../util/csp.js";

const RULE_ID = "WEB-CSP-002";
const RULE_VERSION = 1;

/**
 * Rule-quality-bar answers (V1.2.6, CSP deep analysis - part 1 of 2):
 *
 * - What exactly is observed? Whether the EFFECTIVE script directive
 *   (script-src if declared, else default-src as CSP's own documented
 *   fallback) contains 'unsafe-eval', a bare wildcard `*` source, or
 *   'unsafe-inline' WITHOUT a nonce-/hash-source also present in the same
 *   directive.
 * - What does failure prove? That the policy, as written, does not
 *   meaningfully restrict which scripts may execute - defeating CSP's core
 *   purpose as an XSS mitigation, for that specific gap.
 * - What does failure NOT prove? That the site has an XSS vulnerability -
 *   CSP is a defense-in-depth backstop, not evidence of an injection bug by
 *   itself. It also does NOT flag 'unsafe-inline' when a nonce-/hash-source
 *   is ALSO present in the same directive: per the CSP3 spec, browsers that
 *   support nonces/hashes IGNORE 'unsafe-inline' whenever one is present
 *   (it exists only as a fallback for browsers old enough to not support
 *   nonces/hashes at all) - flagging it in that case would overstate the
 *   real risk for modern browsers, which is exactly the false-positive this
 *   project prioritizes avoiding.
 * - What severity is defensible? MEDIUM - the same tier as WEB-CSP-001
 *   (CSP missing entirely). A script directive that allows unsafe
 *   inline/eval or an unrestricted wildcard provides materially the same
 *   lack of protection as having no CSP at all for this specific purpose,
 *   so this rule does not escalate above "as if there were no CSP".
 * - What confidence is defensible? HIGH for 'unsafe-eval' and the bare
 *   wildcard (direct, spec-defined, case-sensitive token matches). HIGH
 *   for 'unsafe-inline' too, since the nonce/hash carve-out above is
 *   itself spec-defined, not a guess.
 * - What false positives exist? None expected for the structural claim
 *   itself; the nonce/hash carve-out above is the main real-world source of
 *   what would otherwise be a false positive, and it is handled explicitly.
 * - How is remediation verified? Re-scan and confirm the effective script
 *   directive no longer contains these tokens.
 *
 * This rule is NOT_APPLICABLE (not "zero findings") when no CSP is present
 * at all - WEB-CSP-001 already reports that as its own, single finding;
 * reporting "the script directive is unsafe" about a policy that doesn't
 * exist would double-count the same root cause and confuse readers with two
 * overlapping findings for one underlying gap.
 */

function buildFinding(
  origin: string,
  discriminator: "unsafe-eval" | "unsafe-inline" | "wildcard",
  title: string,
  technicalImpact: string,
  effectiveDirective: string,
  sourceTokens: string[]
): Finding {
  const scope = { kind: "HEADER" as const, origin, header: "content-security-policy" };
  return {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, discriminator),
    title,
    category: "HEADERS",
    severity: "MEDIUM",
    confidence: "HIGH",
    scope,
    evidence: { effectiveDirective, sourceTokens: sourceTokens.join(" ") },
    technicalImpact,
    businessExplanation:
      "This gap provides materially the same lack of script-injection protection as having no " +
      "Content-Security-Policy at all, so it is rated at the same severity as WEB-CSP-001 (CSP missing), " +
      "never higher - this is a defense-in-depth backstop gap, not by itself proof of an exploitable bug.",
    remediation: {
      summary:
        discriminator === "unsafe-inline"
          ? "Replace 'unsafe-inline' with per-script nonces or hashes, or move inline scripts to external files."
          : discriminator === "unsafe-eval"
            ? "Remove 'unsafe-eval'; refactor code that relies on eval()/Function()/setTimeout(string) to avoid it."
            : "Replace the wildcard with an explicit, minimal list of required script source origins."
    },
    references: [
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src",
      "https://owasp.org/www-community/controls/Content_Security_Policy"
    ]
  };
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const cspValue = getHeaderValue(observations.http.headers, "content-security-policy");
  if (!cspValue || cspValue.trim().length === 0) {
    return notApplicableResult();
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const directives = parseCspDirectives(cspValue);
  const effective = effectiveSources(directives, "script-src", "default-src");

  if (effective === undefined) {
    // Neither script-src nor default-src declared at all: there is no
    // effective script restriction to grade as "unsafe" - this specific,
    // different gap is exactly what WEB-CSP-003 covers (via default-src's
    // absence more generally), not this rule.
    return { status: "EVALUATED", findings: [] };
  }

  const effectiveName = directives.has("script-src") ? "script-src" : "default-src";
  const findings: Finding[] = [];

  if (hasExactToken(effective, "'unsafe-eval'")) {
    findings.push(
      buildFinding(
        origin,
        "unsafe-eval",
        "CSP script directive allows 'unsafe-eval'",
        "'unsafe-eval' permits eval(), Function(), and string-form setTimeout/setInterval to execute " +
          "attacker-controlled strings as code, which is exactly the primitive many XSS payloads rely on.",
        effectiveName,
        effective
      )
    );
  }

  if (hasBareWildcard(effective)) {
    findings.push(
      buildFinding(
        origin,
        "wildcard",
        "CSP script directive allows a bare wildcard source",
        "A bare '*' source permits loading scripts from ANY origin, removing CSP's core protection: " +
          "restricting which hosts may supply executable script.",
        effectiveName,
        effective
      )
    );
  }

  if (hasExactToken(effective, "'unsafe-inline'") && !hasNonceOrHashSource(effective)) {
    findings.push(
      buildFinding(
        origin,
        "unsafe-inline",
        "CSP script directive allows 'unsafe-inline' with no nonce/hash fallback",
        "'unsafe-inline' permits any inline <script> block or inline event handler to execute, which is " +
          "the single most common XSS injection vector CSP is meant to close off.",
        effectiveName,
        effective
      )
    );
  }

  return { status: "EVALUATED", findings };
}

export const cspUnsafeScriptRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "CSP script directive allows unsafe or unrestricted script execution",
  severity: "MEDIUM",
  description:
    "Flags a CSP whose effective script directive (script-src, falling back to default-src) allows " +
    "'unsafe-eval', a bare wildcard source, or 'unsafe-inline' without a nonce/hash fallback. " +
    "NOT_APPLICABLE when no CSP is present at all (see WEB-CSP-001).",
  technicalImpact: "Materially defeats CSP's protection against script-injection (XSS) attacks for the affected directive.",
  businessExplanation: "Same severity as having no CSP at all for this specific gap - a defense-in-depth backstop failure, not a confirmed exploit.",
  remediation: { summary: "Remove 'unsafe-eval'/'unsafe-inline'/wildcard sources from the effective script directive." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src"],
  evaluate
};
