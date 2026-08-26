import type { Finding, RedirectObservation, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { acquisitionFailureResult } from "../util/not-evaluated.js";

const RULE_ID = "WEB-REDIRECT-001";
const RULE_VERSION = 1;

// Comfortably below scanner-core's hard failure cap (DEFAULT_LIMITS.maxRedirects
// = 5, which aborts the scan outright) - this is a softer, "worth a look"
// signal at a chain that is still well within what the scanner will follow.
const LONG_CHAIN_THRESHOLD = 3;

/**
 * Rule-quality-bar answers (V1.2.8, redirect quality analysis):
 *
 * - What exactly is observed? Two narrow, protocol-level facts about the
 *   already-collected redirect chain(s) (`http.redirects` for the target's
 *   own scheme, `httpProbe.redirects` for the dedicated plain-HTTP entry
 *   point WEB-HTTPS-001 uses - evaluated separately only when they are
 *   genuinely different chains, per `ScanObservations`'s own documented
 *   "httpProbe equals http when the target's own scheme is already http:"
 *   rule): (1) any hop within the chain that goes from an https: URL to an
 *   http: URL (a mid-chain downgrade), and (2) a chain with 3 or more hops
 *   before reaching its final response.
 * - What does failure prove? (1) At some point during acquisition, the
 *   connection genuinely dropped to plaintext HTTP even though it had
 *   already reached HTTPS - a real, observable network-exposure window,
 *   structurally identical in kind to what WEB-HTTPS-001 flags for an
 *   entry point that never upgrades at all, just occurring mid-chain
 *   instead of at the start. (2) The chain is unusually long relative to
 *   what most well-configured sites need.
 * - What does failure NOT prove? Neither is claimed to be a confirmed
 *   compromise - (1) is a network-exposure window, not proof interception
 *   occurred; (2) is a hygiene/complexity signal, not a vulnerability - long
 *   chains are often entirely legitimate (domain migrations, geo-routing,
 *   www-canonicalization plus a legacy path rewrite). This rule
 *   deliberately does NOT flag a redirect merely for changing HOST -
 *   cross-host redirects (a marketing domain to an app domain, a CDN alias,
 *   a business's own consolidated domain) are extremely common and
 *   legitimate, and this scanner has no way to distinguish an intentional
 *   business decision from something suspicious without external context
 *   (threat intelligence, an allowlist) it does not have - flagging that
 *   generically would be exactly the "legitimate business redirect
 *   decision flagged without risk evidence" the roadmap explicitly warns
 *   against, so it is intentionally left out (see docs/BACKLOG.md).
 * - What severity is defensible? HIGH for a mid-chain downgrade - the same
 *   tier as WEB-HTTPS-001, since the underlying exposure (plaintext HTTP
 *   carrying whatever the redirect chain was already handling) is the same
 *   kind of gap, just located mid-chain. INFO for chain length - a
 *   complexity/hygiene observation only, never treated as a security
 *   finding on its own.
 * - What confidence is defensible? HIGH for both - direct, unambiguous
 *   reads of the already-collected chain (URL scheme comparison, hop
 *   count), no inference involved.
 * - What false positives exist? None expected for the structural claims
 *   themselves; the main false-positive risk this rule actively avoids is
 *   the cross-host case discussed above, by simply not checking for it.
 * - How is remediation verified? Re-scan and confirm no hop in the chain
 *   transitions from https: to http:, and that the chain is shorter (for
 *   the length signal, which has no fixed pass/fail remediation target -
 *   it is advisory).
 */

function findDowngrades(redirects: RedirectObservation[]): { index: number; hop: RedirectObservation }[] {
  const downgrades: { index: number; hop: RedirectObservation }[] = [];
  redirects.forEach((hop, index) => {
    try {
      const fromScheme = new URL(hop.fromUrl).protocol;
      const toScheme = new URL(hop.toUrl).protocol;
      if (fromScheme === "https:" && toScheme === "http:") {
        downgrades.push({ index, hop });
      }
    } catch {
      // An unparsable URL in the chain is not this rule's concern - the
      // acquisition layer itself already only ever records URLs it
      // successfully navigated to, so this is a defensive no-op, not an
      // expected path.
    }
  });
  return downgrades;
}

function evaluateChain(chainOrigin: string, redirects: RedirectObservation[]): Finding[] {
  const findings: Finding[] = [];
  const scope = { kind: "ORIGIN" as const, origin: chainOrigin };

  for (const { index, hop } of findDowngrades(redirects)) {
    findings.push({
      ruleId: RULE_ID,
      ruleVersion: RULE_VERSION,
      fingerprint: computeFingerprint(RULE_ID, scope, `downgrade:${index}`),
      title: "Redirect chain downgrades from HTTPS to HTTP mid-chain",
      category: "TRANSPORT",
      severity: "HIGH",
      confidence: "HIGH",
      scope,
      evidence: { hopIndex: index, fromUrl: hop.fromUrl, toUrl: hop.toUrl, statusCode: hop.statusCode },
      technicalImpact:
        "The connection reached HTTPS and then was redirected back to plain HTTP before the chain finished, " +
        "reopening the same interception/modification window WEB-HTTPS-001 flags for an entry point that " +
        "never upgrades at all - anyone on the network path during this specific hop can read or alter the " +
        "plaintext request/response.",
      businessExplanation:
        "A single plaintext hop is enough to undermine the protection every other HTTPS/HSTS control on this " +
        "site is trying to provide, since it happens transparently to the user mid-navigation.",
      remediation: {
        summary: "Remove the HTTPS-to-HTTP hop; every redirect in the chain should stay on HTTPS once reached.",
        steps: ["Audit the redirect rule that produced this hop and correct it to redirect to an https:// URL instead."]
      },
      references: ["https://owasp.org/www-project-secure-headers/#http-strict-transport-security"]
    });
  }

  if (redirects.length >= LONG_CHAIN_THRESHOLD) {
    findings.push({
      ruleId: RULE_ID,
      ruleVersion: RULE_VERSION,
      fingerprint: computeFingerprint(RULE_ID, scope, "long-chain"),
      title: "Redirect chain is unusually long",
      category: "TRANSPORT",
      severity: "INFO",
      confidence: "HIGH",
      scope,
      evidence: {
        hopCount: redirects.length,
        chain: redirects.map((r) => `${r.fromUrl} (${r.statusCode}) -> ${r.toUrl}`)
      },
      technicalImpact:
        "Each additional redirect hop is one more opportunity for a misconfiguration (including, but not " +
        "limited to, the downgrade case this same rule checks for separately), and adds latency to every " +
        "request that hits this entry point.",
      businessExplanation:
        "This is a complexity/hygiene observation, not a vulnerability - long chains are often entirely " +
        "legitimate (domain migrations, geo-routing, canonicalization). Shown for awareness only.",
      remediation: { summary: "Consider collapsing the chain to fewer hops where the underlying routing logic allows it." },
      references: []
    });
  }

  return findings;
}

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;
  if (!observations.http && !observations.httpProbe) {
    return acquisitionFailureResult(observations.httpError ?? observations.httpProbeError);
  }

  const findings: Finding[] = [];

  if (observations.http) {
    const origin = new URL(observations.http.requestedUrl).origin;
    findings.push(...evaluateChain(origin, observations.http.redirects));
  }

  // Only evaluate httpProbe separately when it is genuinely a different
  // chain than `http` - per ScanObservations's own documented equality
  // rule ("httpProbe equals http when the target's own scheme is already
  // http:"), evaluating both in that case would produce two
  // fingerprint-identical findings for the exact same chain.
  if (observations.httpProbe && observations.httpProbe.requestedUrl !== observations.http?.requestedUrl) {
    const origin = new URL(observations.httpProbe.requestedUrl).origin;
    findings.push(...evaluateChain(origin, observations.httpProbe.redirects));
  }

  return { status: "EVALUATED", findings };
}

export const redirectQualityRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "TRANSPORT",
  title: "Redirect chain downgrades to HTTP mid-chain, or is unusually long",
  severity: "HIGH",
  description:
    "Flags a redirect chain (target's own scheme, and the dedicated plain-HTTP entry point when it differs) " +
    "that transitions from https: to http: mid-chain (HIGH), or that has 3+ hops (INFO, hygiene only). " +
    "Deliberately does not flag cross-host redirects - too common and legitimate to grade without external context.",
  technicalImpact: "A mid-chain downgrade reopens a plaintext interception window; a long chain adds complexity and latency.",
  businessExplanation: "Redirect chain quality beyond the existing hard hop-count cap and WEB-HTTPS-001's entry-point-only check.",
  remediation: { summary: "Keep every hop on HTTPS once reached; keep chains short where routing logic allows." },
  references: ["https://owasp.org/www-project-secure-headers/#http-strict-transport-security"],
  evaluate
};
