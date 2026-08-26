import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult, notApplicableResult } from "../util/not-evaluated.js";
import { effectiveSources, hasBareWildcard, parseCspDirectives } from "../util/csp.js";

const RULE_ID = "WEB-CSP-003";
const RULE_VERSION = 1;

/**
 * Rule-quality-bar answers (V1.2.6, CSP deep analysis - part 2 of 2):
 *
 * - What exactly is observed? Whether a present CSP leaves object-src
 *   (falling back to default-src, since object-src IS a fetch directive
 *   default-src covers), base-uri (NO fallback - not a fetch directive),
 *   or form-action (NO fallback either) completely undeclared, or declared
 *   with only a bare wildcard `*` source.
 * - What does failure prove? That the policy does not restrict plugin
 *   content embedding (object-src), <base> tag rewriting (base-uri), or
 *   form submission targets (form-action) - three narrow, well-established
 *   CSP hardening directives (OWASP's CSP Cheat Sheet lists all three as
 *   recommended baseline directives).
 * - What does failure NOT prove? An exploitable vulnerability by itself -
 *   exploiting a missing base-uri or form-action restriction requires an
 *   attacker to ALREADY have some HTML-injection primitive on the page
 *   (e.g. to inject a <base> tag or a rogue <form>); this rule cannot know
 *   whether such a primitive exists. It also does not claim frame-ancestors
 *   coverage - that is WEB-FRAME-001's job, deliberately not duplicated
 *   here to avoid double-counting the same gap under two rule IDs.
 * - What severity is defensible? LOW for all three - narrower,
 *   defense-in-depth hardening directives whose exploitation depends on a
 *   separate primitive the scanner cannot observe, distinct from (and
 *   below) WEB-CSP-002's MEDIUM for directives that directly gate script
 *   execution itself.
 * - What confidence is defensible? HIGH - each is a direct, unambiguous
 *   read of whether a specific directive (and its documented fallback, if
 *   any) is present.
 * - What false positives exist? None expected for the structural claim;
 *   a site that deliberately allows same-origin plugin content via a
 *   non-wildcard object-src, for example, is not flagged - only complete
 *   absence or an unrestricted wildcard triggers this rule, mirroring the
 *   conservative "flag absence/wildcard only, never grade partial values"
 *   pattern already used by WEB-PERMISSIONS-001 and WEB-CORS-001.
 * - How is remediation verified? Re-scan and confirm the specific missing
 *   directive is now present and not a bare wildcard.
 *
 * NOT_APPLICABLE (not "zero findings") when no CSP is present at all, for
 * the same reason as WEB-CSP-002: WEB-CSP-001 already reports the absence
 * of CSP entirely as its own finding, and re-reporting "object-src/base-uri/
 * form-action missing" about a nonexistent policy would double-count one
 * root cause across multiple rule IDs.
 */

type MissingDirective = {
  discriminator: "missing-object-src" | "missing-base-uri" | "missing-form-action";
  directiveName: string;
  title: string;
  technicalImpact: string;
  remediationSummary: string;
  referenceUrl: string;
};

const DIRECTIVE_SPECS: MissingDirective[] = [
  {
    discriminator: "missing-object-src",
    directiveName: "object-src",
    title: "CSP does not restrict object-src (or default-src fallback)",
    technicalImpact:
      "Without a restrictive object-src (or default-src fallback), the page may embed plugin content " +
      "(<object>/<embed>/<applet>) from any origin - a legacy but still-relevant vector for script execution " +
      "outside the page's own script directives.",
    remediationSummary: "Add Content-Security-Policy: object-src 'none' (or 'self' if plugin content is required).",
    referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/object-src"
  },
  {
    discriminator: "missing-base-uri",
    directiveName: "base-uri",
    title: "CSP does not restrict base-uri",
    technicalImpact:
      "Without a restrictive base-uri, an attacker with any HTML-injection primitive can inject a <base> tag " +
      "to rewrite all relative URLs on the page (scripts, stylesheets, links) to an attacker-controlled origin - " +
      "note base-uri has NO default-src fallback, so this is unrestricted regardless of other directives.",
    remediationSummary: "Add Content-Security-Policy: base-uri 'self' (or 'none' if no <base> tag is ever needed).",
    referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/base-uri"
  },
  {
    discriminator: "missing-form-action",
    directiveName: "form-action",
    title: "CSP does not restrict form-action",
    technicalImpact:
      "Without a restrictive form-action, an attacker with any HTML-injection primitive can inject a <form> " +
      "that submits to an attacker-controlled origin, exfiltrating whatever the victim enters - note " +
      "form-action has NO default-src fallback, so this is unrestricted regardless of other directives.",
    remediationSummary: "Add Content-Security-Policy: form-action 'self' (or the specific origins forms legitimately submit to).",
    referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/form-action"
  }
];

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
  const scope = { kind: "HEADER" as const, origin, header: "content-security-policy" };
  const findings: Finding[] = [];

  for (const spec of DIRECTIVE_SPECS) {
    // object-src falls back to default-src (a genuine fetch directive);
    // base-uri and form-action have no such fallback per spec.
    const fallback = spec.directiveName === "object-src" ? "default-src" : undefined;
    const sources = effectiveSources(directives, spec.directiveName, fallback);

    const isUnrestricted = sources === undefined || hasBareWildcard(sources);
    if (!isUnrestricted) continue;

    findings.push({
      ruleId: RULE_ID,
      ruleVersion: RULE_VERSION,
      fingerprint: computeFingerprint(RULE_ID, scope, spec.discriminator),
      title: spec.title,
      category: "HEADERS",
      severity: "LOW",
      confidence: "HIGH",
      scope,
      evidence: {
        directive: spec.directiveName,
        observed: sources === undefined ? null : sources.join(" ")
      },
      technicalImpact: spec.technicalImpact,
      businessExplanation:
        "Exploiting this gap requires an attacker to already have a separate HTML-injection primitive on the " +
        "page - this rule flags a defense-in-depth hardening opportunity, not a confirmed vulnerability on its " +
        "own, which is why it is rated LOW.",
      remediation: { summary: spec.remediationSummary },
      references: [spec.referenceUrl]
    });
  }

  return { status: "EVALUATED", findings };
}

export const cspDirectivesRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "CSP omits recommended restrictive directives",
  severity: "LOW",
  description:
    "Flags a present CSP that leaves object-src (or default-src fallback), base-uri, or form-action " +
    "completely undeclared or set to a bare wildcard. NOT_APPLICABLE when no CSP is present at all " +
    "(see WEB-CSP-001). Does not duplicate frame-ancestors coverage (see WEB-FRAME-001).",
  technicalImpact: "Leaves plugin-content embedding, <base> tag rewriting, or form-submission hijacking unrestricted.",
  businessExplanation: "Narrow, defense-in-depth hardening gaps whose exploitation requires a separate injection primitive this scanner cannot observe.",
  remediation: { summary: "Add object-src, base-uri, and form-action directives, each restricted to 'none' or 'self' as appropriate." },
  references: ["https://owasp.org/www-project-secure-headers/#content-security-policy"],
  evaluate
};
