import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-COOP-001";
const RULE_VERSION = 1;

const RECOGNIZED_VALUES = new Set(["unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups"]);

function buildFinding(
  origin: string,
  discriminator: "missing" | "invalid",
  title: string,
  evidence: Record<string, string | boolean>
): Finding {
  const scope = { kind: "HEADER" as const, origin, header: "cross-origin-opener-policy" };
  return {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, discriminator),
    title,
    category: "HEADERS",
    severity: discriminator === "missing" ? "INFO" : "LOW",
    confidence: "HIGH",
    scope,
    evidence,
    technicalImpact:
      "Without Cross-Origin-Opener-Policy, this page shares a browsing context group with cross-origin popups/" +
      "openers it interacts with, which allows some cross-origin window-reference-based attacks and rules out " +
      "cross-origin isolation (needed for powerful APIs like SharedArrayBuffer).",
    businessExplanation:
      "COOP is a narrowly-scoped hardening control most relevant to sites that open or are opened by other " +
      "origins; absence is common and is never rated above INFO/LOW by this rule.",
    remediation: {
      summary: "Send Cross-Origin-Opener-Policy: same-origin, unless cross-origin window interaction is required.",
      steps: ["Cross-Origin-Opener-Policy: same-origin"]
    },
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy"]
  };
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const value = getHeaderValue(observations.http.headers, "cross-origin-opener-policy");

  if (value === undefined || value.trim().length === 0) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "missing", "Cross-Origin-Opener-Policy missing", {
          header: "cross-origin-opener-policy",
          observed: false
        })
      ]
    };
  }

  if (!RECOGNIZED_VALUES.has(value.trim().toLowerCase())) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "invalid", "Cross-Origin-Opener-Policy present but not a recognized value", {
          header: "cross-origin-opener-policy",
          observedValue: value
        })
      ]
    };
  }

  return { status: "EVALUATED", findings: [] };
}

export const coopRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Cross-Origin-Opener-Policy missing or not a recognized value",
  severity: "INFO",
  description: "Flags responses with no Cross-Origin-Opener-Policy header, or an unrecognized value.",
  technicalImpact: "The page shares a browsing context group with cross-origin openers/popups, enabling some window-reference attacks.",
  businessExplanation: "Narrow hardening control most relevant to cross-origin window interaction; absence is never rated above INFO/LOW by this rule.",
  remediation: { summary: "Send Cross-Origin-Opener-Policy: same-origin unless cross-origin window interaction is required." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy"],
  evaluate
};
