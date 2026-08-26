import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-CORP-001";
const RULE_VERSION = 1;

const RECOGNIZED_VALUES = new Set(["same-origin", "same-site", "cross-origin"]);

function buildFinding(
  origin: string,
  discriminator: "missing" | "invalid",
  title: string,
  evidence: Record<string, string | boolean>
): Finding {
  const scope = { kind: "HEADER" as const, origin, header: "cross-origin-resource-policy" };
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
      "Without Cross-Origin-Resource-Policy, this response can be loaded cross-origin by other sites (e.g. " +
      "embedded as an image/script/font from an attacker-controlled page), which matters most for responses " +
      "that shouldn't be readable outside their own origin (side-channel leaks such as Spectre-style attacks " +
      "reading cross-origin resource timing/size).",
    businessExplanation:
      "CORP is a low-cost, narrowly-scoped hardening control - absence is common and not itself a confirmed " +
      "vulnerability for most pages, but is worth surfacing as a hardening opportunity, never automatically " +
      "as a high-severity issue (this rule never does that, by design).",
    remediation: {
      summary: "Send Cross-Origin-Resource-Policy: same-origin (or same-site/cross-origin, depending on intended sharing).",
      steps: ["Cross-Origin-Resource-Policy: same-origin"]
    },
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy"]
  };
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const value = getHeaderValue(observations.http.headers, "cross-origin-resource-policy");

  if (value === undefined || value.trim().length === 0) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "missing", "Cross-Origin-Resource-Policy missing", {
          header: "cross-origin-resource-policy",
          observed: false
        })
      ]
    };
  }

  if (!RECOGNIZED_VALUES.has(value.trim().toLowerCase())) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "invalid", "Cross-Origin-Resource-Policy present but not a recognized value", {
          header: "cross-origin-resource-policy",
          observedValue: value
        })
      ]
    };
  }

  return { status: "EVALUATED", findings: [] };
}

export const corpRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Cross-Origin-Resource-Policy missing or not a recognized value",
  severity: "INFO",
  description: "Flags responses with no Cross-Origin-Resource-Policy header, or an unrecognized value.",
  technicalImpact: "The response can be loaded cross-origin by other sites, which matters for cross-origin-isolation-sensitive resources.",
  businessExplanation: "Low-cost hardening control against cross-origin resource reads; absence is common and never rated above INFO/LOW by this rule.",
  remediation: { summary: "Send Cross-Origin-Resource-Policy: same-origin (or same-site/cross-origin as appropriate)." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy"],
  evaluate
};
