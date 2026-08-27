import { isIPv4, isIPv6 } from "node:net";
import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { acquisitionFailureResult, notApplicableResult } from "../util/not-evaluated.js";

const RULE_ID = "DNS-CAA-001";
const RULE_VERSION = 1;

/**
 * Rule-quality-bar answers (spec's own "don't add a rule until you can
 * answer these" gate). This is V1.4.1's one rule - the first V1.4 (DNS
 * posture) subphase, deliberately scoped to CAA presence alone (not CAA
 * policy content, not any other record type - see this file's final
 * paragraph and docs/BACKLOG.md).
 *
 * - What exactly is observed? Whether ANY hostname in the RFC 8659 SS3
 *   lookup chain (the target's exact hostname, then each parent label
 *   dropped, down to and including the registrable domain per the Public
 *   Suffix List) publishes a CAA resource record set -
 *   `ScanObservations.dnsCaa`, acquired independently of HTTP/TLS
 *   acquisition (see `scanner-core/src/dns/inspect.ts`).
 * - What does failure (absence) prove? That NO certificate authority is
 *   restricted, at the DNS level, from issuing a publicly-trusted TLS
 *   certificate for this domain - any CA that performs standard domain
 *   validation could issue one, whether or not the domain owner intended
 *   that. This is a real, well-defined DNS-level fact, not an inference.
 * - What does failure NOT prove? It does NOT prove any certificate has
 *   actually been mis-issued, nor that misissuance is likely - CAA is a
 *   defense-in-depth control against errant or malicious issuance (a
 *   compromised registrar account, a CA process bug, a social-engineered
 *   validation), not evidence an incident occurred or is imminent. It also
 *   does NOT evaluate CAA POLICY CONTENT for a domain that does publish
 *   one (e.g. whether the `issue` tag list actually includes the CA that
 *   issued the certificate this scan observed, or whether `issuewild` is
 *   set when the domain uses wildcard certificates) - that requires
 *   correlating with `TlsCertificateObservation.issuer` via a CA-name-to-
 *   domain mapping this scanner does not have, and is recorded as its own
 *   `docs/BACKLOG.md` LATER item rather than implemented here.
 * - What severity is defensible? LOW - a hygiene/hardening gap, not a
 *   confirmed weakness, on par with WEB-HSTS-002's missing
 *   `includeSubDomains` finding. Absence is also extremely common (most
 *   domains still don't publish CAA), so treating it as anything above LOW
 *   would misrepresent how routine this gap is.
 * - What confidence is defensible? HIGH for the underlying DNS facts
 *   themselves (each lookup in the chain is a direct, unambiguous
 *   response), and HIGH overall for the "no CAA anywhere in the applicable
 *   chain" conclusion specifically because the climb is grounded in the
 *   Public Suffix List (the same industry-standard data browsers use for
 *   an equivalent boundary problem, cookie/origin scoping) rather than a
 *   guessed heuristic - see `buildCaaLookupChain`'s own doc comment for
 *   its one documented limitation (an unlisted-TLD parent).
 * - What false positives exist? The main structural one is fully closed by
 *   the parent-domain climb itself: a subdomain that correctly relies on
 *   its registrable domain's CAA record is never flagged, because the
 *   climb checks that name too before concluding "none". The one
 *   remaining, documented false-negative (not a false positive) is a CAA
 *   record published on an unlisted-TLD parent this scanner's climb
 *   cannot ground in real suffix data - conservatively left unflagged
 *   rather than guessed at.
 * - How is remediation verified? Re-scan after publishing a CAA record
 *   (at minimum an `issue` tag naming the domain's actual CA) at the
 *   registrable domain or the exact hostname, and confirm this finding no
 *   longer appears.
 *
 * Explicitly NOT in this subphase's scope, each its own `docs/BACKLOG.md`
 * LATER item: CAA policy-content analysis (see above), A/AAAA/CNAME/NS/MX/
 * TXT record posture, and DNSSEC status (Node's `dns.promises` API does
 * not expose the DNS response's Authenticated Data flag or DNSKEY/DS
 * records in a form this scanner could grade without a lower-level raw
 * query library - a separate, dedicated investigation, not a one-line
 * addition alongside CAA).
 */

function evaluate(context: RuleContext): RuleResult {
  const { target, observations } = context;

  if (isIPv4(target.hostname) || isIPv6(target.hostname)) {
    return notApplicableResult();
  }
  if (!observations.dnsCaa) {
    return acquisitionFailureResult(observations.dnsCaaError);
  }
  if (observations.dnsCaa.records.length > 0) {
    return { status: "EVALUATED", findings: [] };
  }

  const scope = { kind: "HOST" as const, hostname: target.hostname };
  const finding: Finding = {
    ruleId: RULE_ID,
    ruleVersion: RULE_VERSION,
    fingerprint: computeFingerprint(RULE_ID, scope, "no-caa-record"),
    title: "No CAA record found for this domain",
    category: "DNS",
    severity: "LOW",
    confidence: "HIGH",
    scope,
    evidence: { checkedHostnames: observations.dnsCaa.checkedHostnames },
    technicalImpact:
      "With no CAA record published anywhere in the applicable domain chain, any publicly trusted certificate " +
      "authority that completes standard domain validation may issue a certificate for this domain - there is no " +
      "DNS-level restriction to a specific, intended CA.",
    businessExplanation:
      "CAA is a defense-in-depth control against errant or malicious certificate issuance (a compromised " +
      "registrar account, a CA process error, a social-engineered validation) - it does not indicate an incident " +
      "has occurred, and most domains today still don't publish one.",
    remediation: {
      summary: "Publish a CAA record naming the domain's actual certificate authority/authorities.",
      steps: [
        "Add a CAA record with an `issue` tag for each CA authorized to issue certificates for this domain.",
        "Add `issuewild` as well if wildcard certificates are used.",
        "Consider an `iodef` tag so the domain owner is notified of any issuance attempt outside the policy."
      ]
    },
    references: ["https://datatracker.ietf.org/doc/html/rfc8659", "https://developer.mozilla.org/en-US/docs/Web/Security/CAA"]
  };

  return { status: "EVALUATED", findings: [finding] };
}

export const dnsCaaRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "DNS",
  title: "No CAA record found for this domain",
  severity: "LOW",
  description:
    "Flags a domain that publishes no CAA record anywhere in its RFC 8659 lookup chain (the exact hostname, up " +
    "through parent domains, to the registrable domain) - meaning no certificate authority is restricted at the " +
    "DNS level. Grades presence only, not policy content (see this rule's own doc comment and docs/BACKLOG.md).",
  technicalImpact: "Any publicly trusted CA completing standard domain validation may issue a certificate for this domain.",
  businessExplanation: "A defense-in-depth gap, not a confirmed weakness - CAA restricts WHO can issue, it does not indicate misissuance has happened.",
  remediation: { summary: "Publish a CAA record naming the domain's authorized certificate authority/authorities." },
  references: ["https://datatracker.ietf.org/doc/html/rfc8659"],
  evaluate
};
