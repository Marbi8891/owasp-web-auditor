import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-PERMISSIONS-001";
const RULE_VERSION = 1;

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const value = getHeaderValue(observations.http.headers, "permissions-policy");
  const scope = { kind: "HEADER" as const, origin, header: "permissions-policy" };

  if (value !== undefined && value.trim().length > 0) {
    return { status: "EVALUATED", findings: [] };
  }

  const finding: Finding = {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, "missing"),
    title: "Permissions-Policy missing",
    category: "HEADERS",
    severity: "INFO",
    confidence: "HIGH",
    scope,
    evidence: { header: "permissions-policy", observed: false },
    technicalImpact:
      "Without a Permissions-Policy, powerful browser features (camera, microphone, geolocation, USB, etc.) " +
      "remain available to the page and to any framed/embedded content by default.",
    businessExplanation:
      "Permissions-Policy limits the blast radius of an XSS or a malicious embedded iframe by disabling " +
      "browser capabilities the site does not actually need.",
    remediation: {
      summary: "Send a Permissions-Policy header that disables features the site does not use.",
      steps: ["Permissions-Policy: geolocation=(), camera=(), microphone=()"]
    },
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"]
  };

  return { status: "EVALUATED", findings: [finding] };
}

export const permissionsPolicyRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Permissions-Policy missing",
  severity: "INFO",
  description: "Flags responses with no Permissions-Policy header at all.",
  technicalImpact: "Powerful browser features remain available with no explicit restriction.",
  businessExplanation: "Limits blast radius of XSS / malicious embeds by disabling unused browser capabilities.",
  remediation: { summary: "Send a Permissions-Policy header disabling unused features." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"],
  evaluate
};
