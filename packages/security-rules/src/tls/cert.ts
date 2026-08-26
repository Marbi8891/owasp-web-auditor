import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { acquisitionFailureResult, notApplicableResult } from "../util/not-evaluated.js";

const RULE_ID = "TLS-CERT-001";
const RULE_VERSION = 1;
const EXPIRING_SOON_CRITICAL_DAYS = 14;
const EXPIRING_SOON_WARNING_DAYS = 30;

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;

  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }
  if (observations.http.finalProtocol !== "https:") {
    return notApplicableResult();
  }
  if (!observations.tls) {
    return acquisitionFailureResult(observations.tlsError);
  }
  if (!observations.tls.present) {
    // HTTPS handshake completed at the transport layer but no certificate was observed - indeterminate.
    return { status: "FAILED", findings: [], error: { code: "TLS_CERT_UNAVAILABLE", message: "No TLS certificate was observed." } };
  }

  const hostname = new URL(observations.http.finalUrl).hostname.replace(/^\[/, "").replace(/\]$/, "");
  const scope = { kind: "CERTIFICATE" as const, hostname };
  const tls = observations.tls;
  const findings: Finding[] = [];

  if (tls.authorized === false) {
    findings.push({
      ruleId: RULE_ID,
      ruleVersion: RULE_VERSION,
      fingerprint: computeFingerprint(RULE_ID, scope, "not-authorized"),
      title: "TLS certificate failed standard validation",
      category: "TLS",
      severity: "HIGH",
      confidence: "HIGH",
      scope,
      evidence: {
        authorized: false,
        authorizationError: tls.authorizationError ?? null,
        issuer: tls.issuer ?? null,
        subject: tls.subject ?? null,
        validFrom: tls.validFrom ?? null,
        validUntil: tls.validUntil ?? null
      },
      technicalImpact:
        "The certificate presented does not chain to a trusted root, or is otherwise invalid (expired, " +
        "revoked-looking, or wrong hostname), so browsers will show a hard security warning and any client " +
        "not clicking through is unable to connect at all - and any client that DOES click through has no " +
        "real transport authenticity guarantee.",
      businessExplanation:
        "An invalid certificate either blocks legitimate users outright or trains them to click through " +
        "security warnings, which also makes them easy prey for an actual man-in-the-middle.",
      remediation: {
        summary: "Install a valid certificate from a trusted CA covering the exact hostname(s) served.",
        steps: ["Verify chain completeness (intermediate certs included).", "Confirm renewal automation is in place."]
      },
      references: ["https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"]
    });
  } else if (tls.hostnameMatch === false) {
    findings.push({
      ruleId: RULE_ID,
      ruleVersion: RULE_VERSION,
      fingerprint: computeFingerprint(RULE_ID, scope, "hostname-mismatch"),
      title: "TLS certificate does not match the hostname",
      category: "TLS",
      severity: "HIGH",
      confidence: "HIGH",
      scope,
      evidence: { hostnameMatch: false, subject: tls.subject ?? null, hostname },
      technicalImpact: "Clients cannot cryptographically confirm they are talking to the intended host.",
      businessExplanation: "Defeats the purpose of TLS: an attacker presenting any valid-but-mismatched cert would look identical to clients that ignore the warning.",
      remediation: { summary: "Issue a certificate whose Subject/SAN covers this exact hostname." },
      references: ["https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"]
    });
  } else if (typeof tls.daysUntilExpiration === "number" && tls.daysUntilExpiration <= EXPIRING_SOON_WARNING_DAYS) {
    const critical = tls.daysUntilExpiration <= EXPIRING_SOON_CRITICAL_DAYS;
    findings.push({
      ruleId: RULE_ID,
      ruleVersion: RULE_VERSION,
      fingerprint: computeFingerprint(RULE_ID, scope, "expiring-soon"),
      title: `TLS certificate expires soon (${tls.daysUntilExpiration} day(s))`,
      category: "TLS",
      severity: critical ? "MEDIUM" : "LOW",
      confidence: "HIGH",
      scope,
      evidence: { daysUntilExpiration: tls.daysUntilExpiration, validUntil: tls.validUntil ?? null },
      technicalImpact: "If renewal is missed, the site will start serving an expired (untrusted) certificate.",
      businessExplanation: "Certificate expiry causes a hard outage for every user until renewed - avoidable with monitoring/automation.",
      remediation: { summary: "Renew the certificate now and verify automated renewal is configured (e.g. ACME/Let's Encrypt)." },
      references: ["https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"]
    });
  }

  return { status: "EVALUATED", findings };
}

export const tlsCertificateRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "TLS",
  title: "TLS certificate validity problems",
  severity: "HIGH",
  description: "Flags TLS certificates that fail standard validation, mismatch the hostname, or expire soon.",
  technicalImpact: "Ranges from a full loss of transport authenticity to an imminent outage.",
  businessExplanation: "Broken or expiring TLS directly blocks or endangers every user of the site.",
  remediation: { summary: "Keep a valid, correctly-scoped, auto-renewing certificate in place." },
  references: ["https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"],
  evaluate
};
