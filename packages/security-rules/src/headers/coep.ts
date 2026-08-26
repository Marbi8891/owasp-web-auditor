import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-COEP-001";
const RULE_VERSION = 1;

const RECOGNIZED_VALUES = new Set(["unsafe-none", "require-corp", "credentialless"]);

function buildFinding(
  origin: string,
  discriminator: "missing" | "invalid",
  title: string,
  evidence: Record<string, string | boolean>
): Finding {
  const scope = { kind: "HEADER" as const, origin, header: "cross-origin-embedder-policy" };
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
      "Without Cross-Origin-Embedder-Policy, this page can load cross-origin subresources that don't explicitly " +
      "opt in via CORP/CORS, which rules out cross-origin isolation (needed for powerful APIs like " +
      "SharedArrayBuffer and precise timers) but is otherwise a compatibility-preserving default.",
    businessExplanation:
      "COEP is a narrowly-scoped hardening control, relevant mainly to pages that need cross-origin isolation; " +
      "absence is the common, compatible default and is never rated above INFO/LOW by this rule.",
    remediation: {
      summary: "Send Cross-Origin-Embedder-Policy: require-corp (or credentialless) only if cross-origin isolation is needed.",
      steps: ["Cross-Origin-Embedder-Policy: require-corp"]
    },
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy"]
  };
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const value = getHeaderValue(observations.http.headers, "cross-origin-embedder-policy");

  if (value === undefined || value.trim().length === 0) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "missing", "Cross-Origin-Embedder-Policy missing", {
          header: "cross-origin-embedder-policy",
          observed: false
        })
      ]
    };
  }

  if (!RECOGNIZED_VALUES.has(value.trim().toLowerCase())) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "invalid", "Cross-Origin-Embedder-Policy present but not a recognized value", {
          header: "cross-origin-embedder-policy",
          observedValue: value
        })
      ]
    };
  }

  return { status: "EVALUATED", findings: [] };
}

export const coepRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Cross-Origin-Embedder-Policy missing or not a recognized value",
  severity: "INFO",
  description: "Flags responses with no Cross-Origin-Embedder-Policy header, or an unrecognized value.",
  technicalImpact: "The page cannot achieve cross-origin isolation; not itself risky, but a hardening gap for pages that need it.",
  businessExplanation: "Narrow hardening control relevant mainly to pages needing cross-origin isolation; absence is never rated above INFO/LOW by this rule.",
  remediation: { summary: "Send Cross-Origin-Embedder-Policy: require-corp only if cross-origin isolation is needed." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy"],
  evaluate
};
