import type { SecurityRule } from "@owasp-web-auditor/contracts";
import { httpsRedirectRule } from "./http/https-redirect.js";
import { tlsCertificateRule } from "./tls/cert.js";
import { hstsRule } from "./headers/hsts.js";
import { cspMissingRule } from "./headers/csp.js";
import { nosniffRule } from "./headers/nosniff.js";
import { referrerPolicyRule } from "./headers/referrer.js";
import { permissionsPolicyRule } from "./headers/permissions.js";
import { frameProtectionRule } from "./headers/frame.js";
import { cookieSecurityRule } from "./headers/cookies.js";
import { corpRule } from "./headers/corp.js";
import { coopRule } from "./headers/coop.js";
import { coepRule } from "./headers/coep.js";
import { corsRule } from "./headers/cors.js";
import { cspUnsafeScriptRule } from "./headers/csp-unsafe-script.js";
import { cspDirectivesRule } from "./headers/csp-directives.js";
import { hstsDeepRule } from "./headers/hsts-deep.js";
import { redirectQualityRule } from "./http/redirect-quality.js";
import { tlsKeyStrengthRule } from "./tls/key-strength.js";
import { dnsCaaRule } from "./dns/caa.js";

/**
 * The full, ordered ruleset. V1 shipped exactly 8 rules (spec #19/#20 of
 * the V1.1 hardening pass explicitly froze this at 8 for that phase). V1.2
 * begins the roadmap's planned expansion; WEB-COOKIES-001 (V1.2.1), the
 * CORP/COOP/COEP trio (V1.2.2-V1.2.4), WEB-CORS-001 (V1.2.5), the
 * WEB-CSP-002/WEB-CSP-003 pair (V1.2.6, CSP deep analysis), WEB-HSTS-002
 * (V1.2.7, HSTS deep analysis), and WEB-REDIRECT-001 (V1.2.8, redirect
 * quality) are additions since, tracked via RULESET_VERSION below.
 * WEB-CSP-001 and WEB-HSTS-001 themselves are unchanged - each
 * deep-analysis check got a new, stable ID rather than being folded into
 * the existing one, per the roadmap's own "keep IDs stable, split
 * logically distinct problems into separate rule IDs" guidance. This
 * completes V1.2's individual subphases; the V1.2 GATE regression pass
 * follows. V1.3.1 adds `TLS-KEY-001` (weak certificate key size) as the
 * first (and, per direct instruction, only) V1.3 (TLS/PKI) rule - see that
 * rule file's own doc comment for why its sibling idea (a weak-cipher-suite
 * denylist) was deliberately NOT added in the same subphase, and
 * `docs/releases/V1_3_REPORT.md` for V1.3's closure at this scope.
 * V1.4.1 adds `DNS-CAA-001` (CAA record presence), the first V1.4 (DNS
 * posture) rule and the first to use the new "DNS" `SecurityCategory`.
 */
export const RULESET: SecurityRule[] = [
  httpsRedirectRule,
  tlsCertificateRule,
  hstsRule,
  cspMissingRule,
  nosniffRule,
  referrerPolicyRule,
  permissionsPolicyRule,
  frameProtectionRule,
  cookieSecurityRule,
  corpRule,
  coopRule,
  coepRule,
  corsRule,
  cspUnsafeScriptRule,
  cspDirectivesRule,
  hstsDeepRule,
  redirectQualityRule,
  tlsKeyStrengthRule,
  dnsCaaRule
];

/** Bump whenever a rule is added, removed, or has an evaluate()/severity change that alters output. */
export const RULESET_VERSION = "1.4.0";

export { httpsRedirectRule } from "./http/https-redirect.js";
export { tlsCertificateRule } from "./tls/cert.js";
export { hstsRule } from "./headers/hsts.js";
export { cspMissingRule } from "./headers/csp.js";
export { nosniffRule } from "./headers/nosniff.js";
export { referrerPolicyRule } from "./headers/referrer.js";
export { permissionsPolicyRule } from "./headers/permissions.js";
export { frameProtectionRule } from "./headers/frame.js";
export { cookieSecurityRule } from "./headers/cookies.js";
export { corpRule } from "./headers/corp.js";
export { coopRule } from "./headers/coop.js";
export { coepRule } from "./headers/coep.js";
export { corsRule } from "./headers/cors.js";
export { cspUnsafeScriptRule } from "./headers/csp-unsafe-script.js";
export { cspDirectivesRule } from "./headers/csp-directives.js";
export { hstsDeepRule } from "./headers/hsts-deep.js";
export { redirectQualityRule } from "./http/redirect-quality.js";
export { tlsKeyStrengthRule } from "./tls/key-strength.js";
export { dnsCaaRule } from "./dns/caa.js";
export { computeFingerprint } from "./fingerprint.js";
