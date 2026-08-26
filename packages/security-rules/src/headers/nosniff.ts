import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-NOSNIFF-001";
const RULE_VERSION = 1;

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const value = getHeaderValue(observations.http.headers, "x-content-type-options");
  const scope = { kind: "HEADER" as const, origin, header: "x-content-type-options" };

  const isCorrect = value !== undefined && value.trim().toLowerCase() === "nosniff";
  if (isCorrect) {
    return { status: "EVALUATED", findings: [] };
  }

  const discriminator = value === undefined ? "missing" : "incorrect-value";
  const finding: Finding = {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, discriminator),
    title:
      discriminator === "missing"
        ? "X-Content-Type-Options missing"
        : "X-Content-Type-Options has an incorrect value",
    category: "HEADERS",
    severity: "LOW",
    confidence: "HIGH",
    scope,
    evidence: { header: "x-content-type-options", observed: value ?? null },
    technicalImpact:
      "Without 'nosniff', some browsers will MIME-sniff response bodies and may execute a response as " +
      "script/HTML even when the server declared a harmless content type, enabling content-type confusion attacks.",
    businessExplanation:
      "This header is a low-cost hardening control against MIME-sniffing based content injection, particularly " +
      "relevant for endpoints that reflect user-controlled content or serve user uploads.",
    remediation: {
      summary: "Send X-Content-Type-Options: nosniff on all responses.",
      steps: ["X-Content-Type-Options: nosniff"]
    },
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"]
  };

  return { status: "EVALUATED", findings: [finding] };
}

export const nosniffRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "X-Content-Type-Options missing or incorrect",
  severity: "LOW",
  description: "Flags responses missing X-Content-Type-Options: nosniff.",
  technicalImpact: "Enables MIME-sniffing based content-type confusion in some browsers.",
  businessExplanation: "Low-cost hardening against content-type confusion attacks.",
  remediation: { summary: "Send X-Content-Type-Options: nosniff on all responses." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
  evaluate
};
