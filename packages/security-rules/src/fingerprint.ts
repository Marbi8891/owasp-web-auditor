import { createHash } from "node:crypto";
import type { FindingScope } from "@owasp-web-auditor/contracts";

function normalizeScope(scope: FindingScope): string {
  switch (scope.kind) {
    case "ORIGIN":
      return `origin:${scope.origin.toLowerCase()}`;
    case "HOST":
      return `host:${scope.hostname.toLowerCase()}`;
    case "CERTIFICATE":
      return `certificate:${scope.hostname.toLowerCase()}`;
    case "HEADER":
      return `header:${scope.origin.toLowerCase()}:${scope.header.toLowerCase()}`;
  }
}

/**
 * Stable identity hash for a finding (spec #27). Deliberately excludes rule
 * version, severity, title/description, remediation text, and scanner
 * version - only `ruleId + normalized scope + discriminator` (the KIND of
 * failure, e.g. "missing" vs "weak-value" - never the raw observed value)
 * feed the hash, so the same underlying issue keeps the same fingerprint
 * across scans and scanner releases.
 */
export function computeFingerprint(ruleId: string, scope: FindingScope, discriminator: string): string {
  const material = `${ruleId}|${normalizeScope(scope)}|${discriminator}`;
  return createHash("sha256").update(material).digest("hex").slice(0, 32);
}
