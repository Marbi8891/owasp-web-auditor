import type { SecurityRule } from "@owasp-web-auditor/contracts";
import { httpsRedirectRule } from "./http/https-redirect.js";
import { tlsCertificateRule } from "./tls/cert.js";
import { hstsRule } from "./headers/hsts.js";
import { cspMissingRule } from "./headers/csp.js";
import { nosniffRule } from "./headers/nosniff.js";
import { referrerPolicyRule } from "./headers/referrer.js";
import { permissionsPolicyRule } from "./headers/permissions.js";
import { frameProtectionRule } from "./headers/frame.js";

/** The full, ordered V1 ruleset (spec #19). Exactly these eight - no more (spec #20). */
export const RULESET: SecurityRule[] = [
  httpsRedirectRule,
  tlsCertificateRule,
  hstsRule,
  cspMissingRule,
  nosniffRule,
  referrerPolicyRule,
  permissionsPolicyRule,
  frameProtectionRule
];

/** Bump whenever a rule is added, removed, or has an evaluate()/severity change that alters output. */
export const RULESET_VERSION = "1.0.0";

export { httpsRedirectRule } from "./http/https-redirect.js";
export { tlsCertificateRule } from "./tls/cert.js";
export { hstsRule } from "./headers/hsts.js";
export { cspMissingRule } from "./headers/csp.js";
export { nosniffRule } from "./headers/nosniff.js";
export { referrerPolicyRule } from "./headers/referrer.js";
export { permissionsPolicyRule } from "./headers/permissions.js";
export { frameProtectionRule } from "./headers/frame.js";
export { computeFingerprint } from "./fingerprint.js";
