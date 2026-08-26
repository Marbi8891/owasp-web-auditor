import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-REFERRER-001";
const RULE_VERSION = 1;

/** Values considered clearly weak: they leak the full referring URL, including to other origins and on downgrade. */
const WEAK_VALUES = new Set(["unsafe-url"]);

/**
 * The complete set of tokens the Referrer Policy spec recognizes. Anything
 * else (a typo, a made-up value, an empty entry from stray commas) is not a
 * policy at all and is skipped during resolution below - never crashes,
 * never silently treated as if it were meaningful.
 */
const RECOGNIZED_VALUES = new Set([
  "no-referrer",
  "no-referrer-when-downgrade",
  "origin",
  "origin-when-cross-origin",
  "same-origin",
  "strict-origin",
  "strict-origin-when-cross-origin",
  "unsafe-url"
]);

/**
 * Resolves the browser-EFFECTIVE policy out of a raw (possibly
 * comma-joined-from-multiple-headers, possibly multi-token) Referrer-Policy
 * value. Per the Referrer Policy spec's parsing algorithm, tokens are walked
 * IN ORDER and each one that is a recognized policy OVERWRITES the running
 * result - so the LAST recognized token wins, not "any weak token anywhere."
 * This is a real, spec-mandated fallback-list mechanism (older browsers that
 * don't understand a newer strict value are meant to fall through to an
 * earlier, more broadly-supported one) - e.g.
 * "unsafe-url, strict-origin-when-cross-origin" is NOT weak: a conformant
 * browser resolves it to strict-origin-when-cross-origin. Unrecognized
 * tokens (typos, empty entries) are simply skipped, never toggling anything.
 */
function resolveEffectivePolicy(raw: string): string | undefined {
  let effective: string | undefined;
  for (const token of raw.split(",").map((v) => v.trim().toLowerCase())) {
    if (RECOGNIZED_VALUES.has(token)) effective = token;
  }
  return effective;
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const raw = getHeaderValue(observations.http.headers, "referrer-policy");
  const scope = { kind: "HEADER" as const, origin, header: "referrer-policy" };

  if (raw === undefined || raw.trim().length === 0) {
    return {
      status: "EVALUATED",
      findings: [buildFinding(scope, "missing", "Referrer-Policy missing", { header: "referrer-policy", observed: false })]
    };
  }

  const effective = resolveEffectivePolicy(raw);

  if (effective === undefined) {
    // The header was present but contained no token a browser recognizes as
    // a policy at all - functionally equivalent to missing (the browser
    // falls back to its own default), but evidence-wise a DIFFERENT fact
    // than "no header sent", so it gets its own discriminator.
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(scope, "invalid", "Referrer-Policy present but not a recognized value", {
          header: "referrer-policy",
          observedValue: raw
        })
      ]
    };
  }

  if (WEAK_VALUES.has(effective)) {
    return {
      status: "EVALUATED",
      findings: [
        buildFinding(scope, "weak-value", "Referrer-Policy uses a clearly weak value", {
          header: "referrer-policy",
          observedValue: raw,
          effectivePolicy: effective
        })
      ]
    };
  }

  return { status: "EVALUATED", findings: [] };
}

function buildFinding(
  scope: { kind: "HEADER"; origin: string; header: string },
  discriminator: "missing" | "invalid" | "weak-value",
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
