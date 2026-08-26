import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { getHeaderValue } from "../util/headers.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-CORS-001";
const RULE_VERSION = 1;

/**
 * Rule-quality-bar answers (spec's own "don't add a rule until you can
 * answer these" gate). V1.2.5 is explicitly scoped to PASSIVE basic CORS
 * posture only (see docs/BACKLOG.md's own note: "Explicitly NOT active CORS
 * probing (no offensive payloads)") - this rule never sends a request with
 * an `Origin` header of its own. It only reads whatever
 * `Access-Control-Allow-Origin` / `Access-Control-Allow-Credentials` headers
 * the existing single root request already returned unconditionally.
 *
 * - What exactly is observed? Whether the root response carries BOTH
 *   `Access-Control-Allow-Origin: *` (the literal wildcard, not a specific
 *   origin) AND `Access-Control-Allow-Credentials: true`, simultaneously,
 *   on a response returned with no `Origin` request header sent at all.
 * - What does failure prove? That the origin is unconditionally emitting a
 *   CORS configuration that contradicts the Fetch/CORS specification: a
 *   literal wildcard `Access-Control-Allow-Origin` can never legitimately
 *   be paired with `Access-Control-Allow-Credentials: true` (compliant
 *   browsers refuse to honor the credentialed response in this exact case).
 *   Its presence is evidence of a copy-pasted or misunderstood CORS setup.
 * - What does failure NOT prove? It does NOT prove an exploitable
 *   credentialed cross-origin read exists in practice - spec-compliant
 *   browsers already reject this literal-wildcard-plus-credentials
 *   combination, so the immediate browser-enforced risk is low. It also
 *   does NOT tell us whether this server instead REFLECTS an arbitrary
 *   request `Origin` back verbatim while also setting
 *   `Access-Control-Allow-Credentials: true` - that reflection pattern is
 *   the genuinely dangerous, actually-exploitable CORS misconfiguration,
 *   but detecting it requires sending a probing `Origin` header and
 *   comparing the echoed value, which this phase deliberately does not do
 *   (see docs/BACKLOG.md). A site with the dangerous reflection pattern and
 *   NOT the wildcard pattern will not be flagged by this rule - a known,
 *   accepted, and documented false-negative, preferred over active probing.
 *   Absence of `Access-Control-Allow-Origin` entirely is NOT a finding: no
 *   CORS headers at all is the strict/safe default (unlike CORP/COOP/COEP,
 *   where absence means opting out of an *available* protection, absence of
 *   CORS headers means no cross-origin access was granted in the first
 *   place). A single fixed-origin `Access-Control-Allow-Origin` value paired
 *   with credentials is also NOT flagged - that is a common, legitimate
 *   pattern for a known trusted origin, and without probing we cannot tell
 *   whether it is fixed or reflected, so this rule does not guess.
 * - What severity is defensible? LOW - the immediate real-world browser risk
 *   is largely mitigated by spec compliance, so this is a hardening/hygiene
 *   signal rather than a confirmed exploitable weakness.
 * - What confidence is defensible? HIGH - the header values themselves are
 *   read directly and unambiguously; there is no inference involved in the
 *   structural claim.
 * - What false positives exist? None expected for the STRUCTURAL claim
 *   itself (the two headers either are or aren't both present with these
 *   exact values); the only "false positive" risk is a reader assuming this
 *   means "actively exploitable," which the wording here deliberately
 *   avoids claiming.
 * - How is remediation verified? Re-scan and confirm the response no longer
 *   sends both headers together (either drop the wildcard in favor of a
 *   specific allowed origin, or drop credentials support).
 */

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }

  const origin = new URL(observations.http.finalUrl).origin;
  const allowOrigin = getHeaderValue(observations.http.headers, "access-control-allow-origin");
  const allowCredentials = getHeaderValue(observations.http.headers, "access-control-allow-credentials");

  const isWildcard = allowOrigin?.trim() === "*";
  const isCredentialed = allowCredentials?.trim().toLowerCase() === "true";

  if (!isWildcard || !isCredentialed) {
    return { status: "EVALUATED", findings: [] };
  }

  const scope = { kind: "HEADER" as const, origin, header: "access-control-allow-origin" };
  const finding: Finding = {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, "wildcard-with-credentials"),
    title: "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true",
    category: "HEADERS",
    severity: "LOW",
    confidence: "HIGH",
    scope,
    evidence: {
      accessControlAllowOrigin: allowOrigin ?? null,
      accessControlAllowCredentials: allowCredentials ?? null
    },
    technicalImpact:
      "This combination contradicts the CORS specification - a literal wildcard origin can never legitimately " +
      "be paired with credentialed responses, and compliant browsers refuse to honor the credentialed response " +
      "in this exact case. Its presence indicates a misconfigured or copy-pasted CORS setup that does not do " +
      "what it was likely intended to do.",
    businessExplanation:
      "This is a passive, single-request check with no probing `Origin` header sent - it cannot detect the " +
      "more dangerous pattern of reflecting an arbitrary request Origin back with credentials enabled, which " +
      "requires active probing this phase deliberately does not perform. Treat this as a configuration hygiene " +
      "signal to review, not a confirmed exploitable vulnerability.",
    remediation: {
      summary:
        "Do not combine a wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true. " +
        "Either serve a specific, validated origin (never a reflected arbitrary one) when credentials are " +
        "needed, or drop Access-Control-Allow-Credentials if a wildcard origin is intentional."
    },
    references: [
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Credentials",
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin",
      "https://fetch.spec.whatwg.org/#http-access-control-allow-credentials"
    ]
  };

  return { status: "EVALUATED", findings: [finding] };
}

export const corsRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "HEADERS",
  title: "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true",
  severity: "LOW",
  description:
    "Flags a response that unconditionally sends both a wildcard Access-Control-Allow-Origin and " +
    "Access-Control-Allow-Credentials: true - a spec-contradicting combination browsers refuse to honor, " +
    "but a sign of CORS misconfiguration. Passive only: never sends a probing Origin header, so cannot detect " +
    "arbitrary-origin reflection (see this rule's own doc comment and docs/BACKLOG.md).",
  technicalImpact:
    "Indicates a misconfigured CORS setup; the specific combination observed here is blocked by compliant browsers, " +
    "but its presence often correlates with deeper CORS misunderstanding elsewhere in the same deployment.",
  businessExplanation:
    "Low-cost hygiene check on an already-collected response; deliberately does not attempt to detect the more " +
    "dangerous reflected-origin-plus-credentials pattern, which requires active probing out of scope for this phase.",
  remediation: {
    summary: "Never combine a wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true."
  },
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Credentials"],
  evaluate
};
