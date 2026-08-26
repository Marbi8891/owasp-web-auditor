import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-FRAME-001";
const RULE_VERSION = 1;

function cspHasFrameAncestors(csp: string | undefined): boolean {
  if (!csp) return false;
  return /(^|;)\s*frame-ancestors\s+[^;]*[^\s;]/i.test(csp);
}

function xfoIsProtective(xfo: string | undefined): boolean {
  if (!xfo) return false;
  const normalized = xfo.trim().toUpperCase();
  return normalized === "DENY" || normalized === "SAMEORIGIN";
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const csp = getHeaderValue(observations.http.headers, "content-security-policy");
  const xfo = getHeaderValue(observations.http.headers, "x-frame-options");

  const protectedByCsp = cspHasFrameAncestors(csp);
  const protectedByXfo = xfoIsProtective(xfo);

  if (protectedByCsp || protectedByXfo) {
    return { status: "EVALUATED", findings: [] };
  }

  const scope = { kind: "ORIGIN" as const, origin };
  const discriminator = xfo !== undefined ? "weak" : "missing";
  const finding: Finding = {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, discriminator),
    title: "Insufficient protection against framing (clickjacking)",
    category: "HEADERS",
    severity: "MEDIUM",
    confidence: "HIGH",
    scope,
    evidence: {
      xFrameOptions: xfo ?? null,
      cspFrameAncestors: protectedByCsp,
      hasCsp: csp !== undefined
    },
    technicalImpact:
      "Without X-Frame-Options: DENY/SAMEORIGIN or a CSP frame-ancestors directive, the page can be embedded " +
      "in an attacker-controlled iframe, enabling clickjacking (tricking a user into clicking on the framed " +
      "page while a benign-looking overlay is shown).",
    businessExplanation:
      "Clickjacking can be used to trick authenticated users into performing state-changing actions (e.g. " +
      "changing an email/password, approving a payment) without their knowledge.",
    remediation: {
      summary: "Set either a CSP frame-ancestors directive or X-Frame-Options.",
      steps: [
        "Content-Security-Policy: frame-ancestors 'self'",
        "or, for legacy browser support: X-Frame-Options: SAMEORIGIN"
      ]
    },
    references: [
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors"
    ]
  };

  return { status: "EVALUATED", findings: [finding] };
}

export const frameProtectionRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Insufficient protection against framing",
  severity: "MEDIUM",
  description: "Flags responses lacking both X-Frame-Options and a CSP frame-ancestors directive.",
  technicalImpact: "Page can be embedded in a hostile iframe, enabling clickjacking.",
  businessExplanation: "Clickjacking can trick authenticated users into unintended state-changing actions.",
  remediation: { summary: "Set CSP frame-ancestors or X-Frame-Options: DENY/SAMEORIGIN." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"],
  evaluate
};
