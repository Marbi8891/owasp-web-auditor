import type { Finding, RuleContext, RuleResult, SecurityRule, Severity } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult, notApplicableResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-HSTS-001";
const RULE_VERSION = 1;
const RECOMMENDED_MIN_MAX_AGE_SECONDS = 15_552_000; // 180 days

export function parseMaxAge(hsts: string): number | undefined {
  const match = /max-age\s*=\s*"?(\d+)"?/i.exec(hsts);
  return match?.[1] !== undefined ? Number(match[1]) : undefined;
}

/**
 * Exact, case-insensitive directive-name check for HSTS's two valueless
 * flags (includeSubDomains/preload) - deliberately NOT a substring match,
 * so a max-age value or an unrelated future directive can never
 * accidentally contain these letters and be mistaken for the flag. Shared
 * with WEB-HSTS-002 (V1.2.7) rather than duplicated.
 */
export function hasHstsDirective(hsts: string, name: "includesubdomains" | "preload"): boolean {
  return hsts
    .split(";")
    .map((part) => part.trim().toLowerCase())
    .some((part) => part === name);
}

function buildFinding(
  origin: string,
  discriminator: "missing" | "disabled" | "short-max-age",
  severity: Severity,
  title: string,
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
    technicalImpact:
      "Without a sufficient Strict-Transport-Security policy, browsers may still attempt plain-HTTP " +
      "connections to this host (e.g. from a bookmarked http:// link or a stripped link), giving an " +
      "on-path attacker a window to intercept or downgrade the connection (SSL-stripping).",
    businessExplanation:
      "HSTS is what turns 'we support HTTPS' into 'browsers refuse to speak HTTP to us'. Weak or missing " +
      "HSTS leaves users exposed on hostile networks even though the server itself does the right thing.",
    remediation: {
      summary: "Send Strict-Transport-Security with a max-age of at least 180 days on every HTTPS response.",
      steps: [
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "Consider preload once includeSubDomains is confirmed safe for all subdomains."
      ]
    },
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"]
  };
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  if (observations.http.finalProtocol !== "https:") {
    // HSTS is meaningless (and ignored by browsers) over plain HTTP.
    return notApplicableResult();
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const hsts = getHeaderValue(observations.http.headers, "strict-transport-security");

  if (!hsts || hsts.trim().length === 0) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "missing", "MEDIUM", "Strict-Transport-Security missing", {
          header: "strict-transport-security",
          observed: false
        })
      ]
    };
  }

  const maxAge = parseMaxAge(hsts);
  if (maxAge === undefined || maxAge === 0) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "disabled", "MEDIUM", "Strict-Transport-Security configuration incomplete", {
          header: "strict-transport-security",
          observedValue: hsts,
          maxAge: maxAge ?? -1
        })
      ]
    };
  }

  if (maxAge < RECOMMENDED_MIN_MAX_AGE_SECONDS) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(origin, "short-max-age", "LOW", "Strict-Transport-Security max-age is too short", {
          header: "strict-transport-security",
          observedValue: hsts,
          maxAge,
          recommendedMinimum: RECOMMENDED_MIN_MAX_AGE_SECONDS
        })
      ]
    };
  }

  return { status: "EVALUATED", findings: [] };
}

export const hstsRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "TRANSPORT",
  title: "Strict-Transport-Security missing or clearly insufficient",
  severity: "MEDIUM",
  description: "Flags HTTPS responses without a sufficient Strict-Transport-Security policy.",
  technicalImpact: "Browsers may still attempt plain HTTP to this host, enabling SSL-stripping on hostile networks.",
  businessExplanation: "HSTS is what makes HTTPS-only enforcement a browser-side guarantee rather than a hope.",
  remediation: {
    summary: "Send Strict-Transport-Security with max-age >= 180 days on every HTTPS response.",
    steps: ["Strict-Transport-Security: max-age=31536000; includeSubDomains"]
  },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
  evaluate
};
