import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult, notApplicableResult } from "../util/not-evaluated.js";
import { hasHstsDirective, parseMaxAge } from "./hsts.js";

const RULE_ID = "WEB-HSTS-002";
const RULE_VERSION = 1;

// The actual, published technical minimums for submission to the browser
// HSTS preload list (hstspreload.org): max-age >= 1 year and
// includeSubDomains present, IN ADDITION TO the preload token itself. This
// is a materially higher, differently-sourced bar than
// WEB-HSTS-001's generic 180-day hardening minimum, and only matters at all
// once a site has already declared preload intent by sending the token -
// this rule never suggests adding preload (per the roadmap's own "do not
// auto-recommend preload" constraint), it only checks internal consistency
// for sites that already asked for it.
const PRELOAD_MIN_MAX_AGE_SECONDS = 31_536_000; // 1 year

/**
 * Rule-quality-bar answers (V1.2.7, HSTS deep analysis):
 *
 * - What exactly is observed? Two independent, narrow facts about an
 *   already-present, already-valid (non-zero max-age) HSTS policy: (1)
 *   whether `includeSubDomains` is declared, and (2) - only when the site
 *   itself has declared `preload` - whether the policy also meets the
 *   preload list's own published minimums (max-age >= 1 year AND
 *   includeSubDomains).
 * - What does failure prove? (1) Subdomains of this host are not covered by
 *   this HSTS policy, so a subdomain could still be reached over plain
 *   HTTP even though the main host enforces HTTPS. (2) The site has
 *   signaled preload intent via the token, but the policy as configured
 *   would not currently qualify for preload-list submission - the token is
 *   present but functionally inert for that purpose.
 * - What does failure NOT prove? Neither finding means HTTPS itself is
 *   broken - WEB-HSTS-001 already covers "no usable HSTS at all" and this
 *   rule is NOT_APPLICABLE (not "zero findings") in exactly that case, to
 *   avoid re-reporting the same root cause under a second rule ID. Missing
 *   includeSubDomains does NOT prove a subdomain is actually vulnerable -
 *   only that THIS policy doesn't extend protection there (the subdomain
 *   may have its own, separate HSTS policy this scanner doesn't observe,
 *   since V1 only scans one target at a time).
 * - What severity is defensible? LOW for missing includeSubDomains - a
 *   real, narrower gap than missing HSTS entirely. INFO for
 *   preload-eligibility-not-met - this is a consistency/intent-vs-
 *   configuration observation, not a reduction in the site's actual
 *   baseline protection (the site's real security posture is exactly what
 *   WEB-HSTS-001 already graded; this only notes that the extra "preload"
 *   token won't do what it appears intended to do yet).
 * - What confidence is defensible? HIGH for both - direct, unambiguous
 *   reads of whether specific, exactly-matched directive tokens are
 *   present, and a direct numeric comparison against a publicly documented
 *   external threshold.
 * - What false positives exist? None expected - both checks use exact
 *   directive-name matching (never a substring match that could
 *   accidentally trigger on an unrelated future directive).
 * - How is remediation verified? Re-scan and confirm includeSubDomains is
 *   present, and - only if preload was already declared - that max-age
 *   also meets the 1-year minimum.
 */

function buildFinding(
  origin: string,
  discriminator: "missing-includesubdomains" | "preload-eligibility-not-met",
  title: string,
  severity: "LOW" | "INFO",
  technicalImpact: string,
  remediationSummary: string,
  evidence: Record<string, string | number | boolean>
): Finding {
  const scope = { kind: "HEADER" as const, origin, header: "strict-transport-security" };
  return {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, discriminator),
    title,
    category: "TRANSPORT",
    severity,
    confidence: "HIGH",
    scope,
    evidence,
    technicalImpact,
    businessExplanation:
      "This is a narrower, additional check on top of WEB-HSTS-001's baseline grading - it never fires when " +
      "HSTS is missing or disabled entirely (that root cause is WEB-HSTS-001's own finding), and it never " +
      "recommends adopting preload; it only checks internal consistency for a site that already declared it.",
    remediation: { summary: remediationSummary },
    references: [
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
      "https://hstspreload.org/#deployment-recommendations"
    ]
  };
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  if (observations.http.finalProtocol !== "https:") {
    return notApplicableResult();
  }

  const hsts = getHeaderValue(observations.http.headers, "strict-transport-security");
  if (!hsts || hsts.trim().length === 0) {
    // No HSTS at all: WEB-HSTS-001 already owns this gap.
    return notApplicableResult();
  }

  const maxAge = parseMaxAge(hsts);
  if (maxAge === undefined || maxAge === 0) {
    // No REAL policy in effect (unparsable or explicitly disabled):
    // WEB-HSTS-001 already owns this gap too - nothing here to deepen.
    return notApplicableResult();
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const includeSubDomains = hasHstsDirective(hsts, "includesubdomains");
  const preload = hasHstsDirective(hsts, "preload");
  const findings: Finding[] = [];

  if (!includeSubDomains) {
    findings.push(
      buildFinding(
        origin,
        "missing-includesubdomains",
        "Strict-Transport-Security does not include subdomains",
        "LOW",
        "Without includeSubDomains, this HSTS policy protects only the exact host it was sent from - a " +
          "subdomain can still be reached over plain HTTP and downgraded/intercepted on a hostile network, " +
          "even though the main host itself enforces HTTPS.",
        "Add includeSubDomains once confirmed safe for every subdomain (a subdomain that cannot yet serve " +
          "HTTPS would itself become unreachable).",
        { header: "strict-transport-security", observedValue: hsts, includeSubDomains: false }
      )
    );
  }

  if (preload && (maxAge < PRELOAD_MIN_MAX_AGE_SECONDS || !includeSubDomains)) {
    findings.push(
      buildFinding(
        origin,
        "preload-eligibility-not-met",
        "Strict-Transport-Security declares preload without meeting the preload list's minimum requirements",
        "INFO",
        "The preload token is present, but the preload list's own published submission requirements " +
          "(max-age >= 1 year AND includeSubDomains) are not both met - the token is currently inert for " +
          "that purpose, not an active security gap on its own.",
        "If preload submission is intended, raise max-age to at least 31536000 and add includeSubDomains; " +
          "otherwise, no action is required - this scanner never recommends preload adoption itself.",
        {
          header: "strict-transport-security",
          observedValue: hsts,
          maxAge,
          includeSubDomains,
          requiredMinMaxAge: PRELOAD_MIN_MAX_AGE_SECONDS
        }
      )
    );
  }

  return { status: "EVALUATED", findings };
}

export const hstsDeepRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "TRANSPORT",
  title: "HSTS present but missing includeSubDomains, or preload declared without meeting its minimums",
  severity: "LOW",
  description:
    "Flags an already-valid HSTS policy that omits includeSubDomains, or that declares preload without " +
    "meeting the preload list's own published minimum requirements. NOT_APPLICABLE when HSTS is missing or " +
    "disabled entirely (see WEB-HSTS-001). Never recommends adopting preload.",
  technicalImpact: "Subdomains may remain reachable over plain HTTP, or a declared preload intent may not actually qualify for submission.",
  businessExplanation: "A narrower, additional check beyond WEB-HSTS-001's baseline max-age grading; never escalates beyond LOW.",
  remediation: { summary: "Add includeSubDomains once safe for all subdomains; only address preload eligibility if preload was already intended." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
  evaluate
};
