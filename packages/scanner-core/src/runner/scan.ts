import type {
  CheckEvaluation,
  Finding,
  ScanObservations,
  ScanResult,
  ScanStatus,
  ScanTarget
} from "@owasp-web-auditor/contracts";
import { computeScore, SCORING_VERSION } from "@owasp-web-auditor/scoring";
import { RULESET, RULESET_VERSION } from "@owasp-web-auditor/security-rules";
import { toSafeError } from "../errors.js";
import type { NetworkLimits } from "../http/limits.js";
import { DEFAULT_LIMITS } from "../http/limits.js";
import { collectObservations } from "../observations/collect.js";
import { normalizeTarget } from "../target/normalize.js";

export const SCANNER_VERSION = "0.1.0";

export type ScanOptions = {
  url: string;
  limits?: Partial<NetworkLimits>;
  /**
   * Optional cancellation (spec #46). Aborting closes any in-flight sockets
   * (HTTP requests, DNS lookups, TLS handshakes) rather than leaving them to
   * time out on their own, and `scan()` rejects with a `NetworkAcquisitionError`
   * whose `code` is `"ABORTED"`.
   */
  signal?: AbortSignal;
};

/**
 * GUARD (added V1.4.1, see DNS-CAA-001 and scoring/coverage.ts's matching
 * guard): a NOT_APPLICABLE result only counts as "conclusive" for the
 * overall scan status when at least one evaluation reached a genuine
 * EVALUATED/PARTIAL conclusion somewhere in the same scan. Without this,
 * a fully-blocked target (private IP, SSRF-blocked) that also happens to
 * be a bare IP literal would report overall "PARTIAL" purely because
 * DNS-CAA-001's NOT_APPLICABLE (a bare IP can never have a CAA record,
 * decided from `target.hostname` syntax alone, no observation needed) -
 * breaking the "a scan against a private target fails closed as FAILED"
 * invariant (docs/SECURITY_MODEL.md) even though acquisition genuinely
 * never happened. See coverage.ts's own doc comment for the full
 * reasoning; both guards must stay in sync.
 */
export function deriveScanStatus(evaluations: CheckEvaluation[]): ScanStatus {
  const hasGenuineEvaluation = evaluations.some((e) => e.status === "EVALUATED" || e.status === "PARTIAL");
  if (!hasGenuineEvaluation) return "FAILED";
  const conclusive = (s: CheckEvaluation["status"]) => s === "EVALUATED" || s === "NOT_APPLICABLE" || s === "PARTIAL";
  if (evaluations.every((e) => conclusive(e.status))) return "COMPLETED";
  return "PARTIAL";
}

/**
 * Runs the full V1 ruleset against already-acquired observations. Exported
 * so tests can exercise real acquisition (via collectObservations, possibly
 * with its test-only loopback allowlist - see http/fetch.ts) followed by
 * real rule evaluation, without needing `scan()` itself to expose any way
 * to bypass the safe-target policy.
 */
export function runRuleset(
  target: ScanTarget,
  observations: ScanObservations
): { evaluations: CheckEvaluation[]; findings: Finding[] } {
  const evaluations: CheckEvaluation[] = [];
  const findings: Finding[] = [];

  for (const rule of RULESET) {
    try {
      const result = rule.evaluate({ target, observations });
      evaluations.push({
        ruleId: rule.id,
        ruleVersion: rule.version,
        status: result.status,
        ...(result.error ? { error: result.error } : {})
      });
      findings.push(...result.findings);
    } catch (err) {
      evaluations.push({
        ruleId: rule.id,
        ruleVersion: rule.version,
        status: "FAILED",
        error: toSafeError(err)
      });
    }
  }

  return { evaluations, findings };
}

/**
 * The scanner's public library API (spec #55). Framework-agnostic: no
 * NestJS, no queue, no persistence. Throws InvalidTargetError for malformed
 * input (exit code 2 at the CLI layer); everything else - including a
 * safety-policy block (SSRF/DNS-rebinding) - is captured as a FAILED
 * evaluation with a safe, explicit error rather than an exception, so the
 * caller always gets a well-formed ScanResult to inspect and report on.
 */
export async function scan(options: ScanOptions): Promise<ScanResult> {
  const startedAt = new Date().toISOString();
  const limits: NetworkLimits = { ...DEFAULT_LIMITS, ...options.limits };

  const target = normalizeTarget(options.url);
  const observations = await collectObservations(target, limits, {
    ...(options.signal ? { signal: options.signal } : {})
  });
  const { evaluations, findings } = runRuleset(target, observations);

  const score = computeScore(findings, evaluations);
  const status = deriveScanStatus(evaluations);
  const completedAt = new Date().toISOString();

  return {
    target,
    startedAt,
    completedAt,
    status,
    scannerVersion: SCANNER_VERSION,
    rulesetVersion: RULESET_VERSION,
    scoringVersion: String(SCORING_VERSION),
    evaluations,
    findings,
    score
  };
}
