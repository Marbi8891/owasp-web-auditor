import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-CSP-001";
const RULE_VERSION = 1;

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const csp = getHeaderValue(observations.http.headers, "content-security-policy");

  if (!csp || csp.trim().length === 0) {
    const scope = { kind: "HEADER" as const, origin, header: "content-security-policy" };
    const finding: Finding = {
      ruleId: RULE_ID,
      ruleVersion: RULE_VERSION,
      fingerprint: computeFingerprint(RULE_ID, scope, "missing"),
      title: "Content-Security-Policy missing",
      category: "HEADERS",
      severity: "MEDIUM",
      confidence: "HIGH",
      scope,
      evidence: { header: "content-security-policy", observed: false },
      technicalImpact:
        "Without a Content-Security-Policy, the browser applies no restriction on which scripts, styles, or " +
        "other resources the page may load or execute, so a single injection point (e.g. reflected/stored XSS) " +
        "can run arbitrary attacker-controlled script in the victim's session.",
      businessExplanation:
        "CSP is the browser-side backstop against cross-site scripting. Its absence means one overlooked " +
        "injection bug can escalate directly to session hijacking, credential theft, or account takeover.",
      remediation: {
        summary: "Add a Content-Security-Policy response header on all HTML responses.",
        steps: [
          "Start with a strict baseline, e.g. default-src 'self'.",
          "Explicitly allow only the script/style/image/connect sources the site actually needs.",
          "Roll out with Content-Security-Policy-Report-Only first to catch breakage before enforcing."
        ]
      },
      references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", "https://owasp.org/www-community/controls/Content_Security_Policy"]
    };
    return { status: "EVALUATED", findings: [finding] };
  }

  return { status: "EVALUATED", findings: [] };
}

export const cspMissingRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Content-Security-Policy missing",
  severity: "MEDIUM",
  description: "Flags responses that do not set a Content-Security-Policy header.",
  technicalImpact: "No browser-side restriction on script/resource execution, widening the blast radius of any injection bug.",
  businessExplanation: "CSP is the primary browser-side backstop against XSS-driven account takeover.",
  remediation: {
    summary: "Add a Content-Security-Policy response header on all HTML responses.",
    steps: ["Start from default-src 'self'.", "Allow only sources actually required.", "Roll out report-only first."]
  },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
  evaluate
};
