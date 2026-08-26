import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-HTTPS-001";
const RULE_VERSION = 1;

/**
 * Uses `observations.httpProbe` exclusively - the dedicated plain-HTTP
 * entry-point acquisition (see scanner-core/observations/collect.ts) -
 * never the target's own (possibly already-https) observation. This is
 * what lets the rule evaluate the same way regardless of whether the user
 * passed "example.com" or "https://example.com".
 */
function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.httpProbe) {
    return acquisitionFailureResult(observations.httpProbeError);
  }

  if (observations.httpProbe.finalProtocol === "https:") {
    return { status: "EVALUATED", findings: [] };
  }

  const origin = new URL(observations.httpProbe.requestedUrl).origin;
  const scope = { kind: "ORIGIN" as const, origin };
  const finding: Finding = {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, "no-upgrade"),
    title: "HTTP does not redirect to HTTPS",
    category: "TRANSPORT",
    severity: "HIGH",
    confidence: "HIGH",
    scope,
    evidence: {
      finalProtocol: observations.httpProbe.finalProtocol,
      finalUrl: observations.httpProbe.finalUrl,
      statusCode: observations.httpProbe.statusCode
    },
    technicalImpact:
      "Requests to the plain-HTTP entry point are served (or redirected) without ever reaching HTTPS, so " +
      "credentials, session cookies, and page content can be intercepted or modified in transit by anyone " +
      "on the network path (coffee-shop Wi-Fi, a compromised router, a malicious ISP).",
    businessExplanation:
      "Any user who types the bare domain or clicks an http:// link gets an entirely unencrypted session " +
      "instead of being safely upgraded, undermining every other transport security control on the site.",
    remediation: {
      summary: "Redirect all plain-HTTP requests to HTTPS with a 301/308 on the very first response.",
      steps: [
        "Terminate HTTP only to issue: HTTP/1.1 301 Moved Permanently, Location: https://<host>/...",
        "Follow up with HSTS (see WEB-HSTS-001) so browsers stop trying HTTP at all."
      ]
    },
    references: ["https://owasp.org/www-project-secure-headers/#http-strict-transport-security"]
  };

  return { status: "EVALUATED", findings: [finding] };
}

export const httpsRedirectRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "TRANSPORT",
  title: "HTTP does not redirect to HTTPS",
  severity: "HIGH",
  description: "Flags hosts whose plain-HTTP entry point does not end up on HTTPS.",
  technicalImpact: "Traffic can be intercepted or modified in transit before any upgrade occurs.",
  businessExplanation: "Undermines every other transport security control if the entry point itself is cleartext.",
  remediation: { summary: "Redirect all HTTP requests to HTTPS on the first response, then add HSTS." },
  references: ["https://owasp.org/www-project-secure-headers/#http-strict-transport-security"],
  evaluate
};
