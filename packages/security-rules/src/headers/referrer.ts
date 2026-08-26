import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-REFERRER-001";
const RULE_VERSION = 1;

/** Values considered clearly weak: they leak the full referring URL, including to other origins and on downgrade. */
const WEAK_VALUES = new Set(["unsafe-url"]);

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const raw = getHeaderValue(observations.http.headers, "referrer-policy");
  const scope = { kind: "HEADER" as const, origin, header: "referrer-policy" };

  // A Referrer-Policy header may list multiple comma-separated policies (fallback list);
  // only the last valid one is honored by browsers, but for a "clearly weak" check we
  // treat it as weak if ANY listed value is the unsafe one.
  const values = (raw ?? "")
    .split(",")
    .map((v) => v.trim().toLowerCase())
    .filter((v) => v.length > 0);

  if (raw === undefined || values.length === 0) {
    return {
      status: "EVALUATED",
      findings: [buildFinding(scope, "missing", "Referrer-Policy missing", { header: "referrer-policy", observed: false })]
    };
  }

  if (values.some((v) => WEAK_VALUES.has(v))) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(scope, "weak-value", "Referrer-Policy uses a clearly weak value", {
          header: "referrer-policy",
          observedValue: raw
        })
      ]
    };
  }

  return { status: "EVALUATED", findings: [] };
}

function buildFinding(
  scope: { kind: "HEADER"; origin: string; header: string },
  discriminator: "missing" | "weak-value",
  title: string,
  evidence: Record<string, string | number | boolean>
): Finding {
  return {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, discriminator),
    title,
    category: "HEADERS",
    severity: "LOW",
    confidence: "HIGH",
    scope,
    evidence,
    technicalImpact:
      "A missing or 'unsafe-url' Referrer-Policy causes full request URLs (which may contain session tokens, " +
      "password-reset codes, or other sensitive query parameters) to leak to third-party origins linked from the page.",
    businessExplanation:
      "Referrer leakage is a common source of accidental token/URL disclosure to analytics providers, ad " +
      "networks, or any third-party resource embedded on the page.",
    remediation: {
      summary: "Send a restrictive Referrer-Policy such as strict-origin-when-cross-origin or no-referrer.",
      steps: ["Referrer-Policy: strict-origin-when-cross-origin"]
    },
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"]
  };
}

export const referrerPolicyRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Referrer-Policy missing or clearly weak",
  severity: "LOW",
  description: "Flags responses with no Referrer-Policy or a clearly weak one (unsafe-url).",
  technicalImpact: "Full request URLs may leak to third-party origins via the Referer header.",
  businessExplanation: "Common source of accidental sensitive-URL disclosure to third parties.",
  remediation: { summary: "Send Referrer-Policy: strict-origin-when-cross-origin or stricter." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"],
  evaluate
};
