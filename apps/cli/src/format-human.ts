import type { Finding, ScanResult, Severity } from "@owasp-web-auditor/contracts";

const SEVERITY_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

function formatEvidence(evidence: Finding["evidence"]): string {
  return Object.entries(evidence)
    .map(([key, value]) => `${key}=${JSON.stringify(value)}`)
    .join(", ");
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

export function formatHuman(result: ScanResult): string {
  const lines: string[] = [];
  const counts = countBySeverity(result.findings);

  lines.push("OWASP Web Auditor");
  lines.push("");
  lines.push("Target");
  lines.push(result.target.origin);
  lines.push("");

  // SECURITY INVARIANT (spec #25): a scan where NOTHING could be evaluated
  // (coverage 0%) must never be presented next to a bare, prominent "100/100"
  // - that reads as "this site is secure" to anyone skimming the top of the
  // report, when the honest fact is "the scanner could not check anything at
  // all". The underlying score.value stays a well-defined number in JSON
  // output (100 - zero penalty, mathematically correct), but the human
  // report replaces the misleading headline entirely when there is no
  // coverage to back it up.
  if (result.score.coverage === 0) {
    lines.push("Security score: NOT AVAILABLE - 0% coverage, no checks could be completed");
    lines.push(`Scan status: ${result.status}`);
    lines.push("");
    lines.push(
      "This scan produced no usable evidence about this target - every check failed before it could reach a " +
        "conclusion. This is NOT a clean bill of health; it means the scanner could not observe the target at all " +
        "(network failure, DNS failure, or the target being unreachable/blocked are the usual causes - see " +
        "'Checks that could not be evaluated' below)."
    );
    lines.push("");
  } else {
    lines.push(`Security score: ${result.score.value}/100`);
    lines.push(`Coverage: ${Math.round(result.score.coverage * 100)}%`);
    lines.push(`Scan status: ${result.status}`);
    lines.push("");

    for (const severity of SEVERITY_ORDER) {
      lines.push(`${severity.padEnd(10)}${counts[severity]}`);
    }
    lines.push("");
  }

  if (result.score.coverage === 0) {
    // Deliberately say nothing here: "no findings" would itself misleadingly
    // imply something was actually checked and came back clean. The
    // explanatory paragraph above already covers this case honestly.
  } else if (result.findings.length === 0) {
    lines.push("No findings were detected within the checks successfully evaluated by this scanner.");
  } else {
    lines.push("Findings");
    lines.push("");
    for (const finding of sortFindings(result.findings)) {
      lines.push(`[${finding.severity}] ${finding.title} (confidence: ${finding.confidence})`);
      lines.push(`  Why it matters: ${finding.technicalImpact}`);
      lines.push(`  Evidence: ${formatEvidence(finding.evidence)}`);
      lines.push(`  How to fix: ${finding.remediation.summary}`);
      lines.push(`  Rule: ${finding.ruleId} v${finding.ruleVersion} (fingerprint ${finding.fingerprint.slice(0, 12)})`);
      lines.push("");
    }
  }

  const inconclusive = result.evaluations.filter((e) => e.status === "FAILED" || e.status === "UNKNOWN");
  if (inconclusive.length > 0) {
    lines.push("Checks that could not be evaluated");
    lines.push("");
    for (const evaluation of inconclusive) {
      lines.push(`  ${evaluation.ruleId}: ${evaluation.status}${evaluation.error ? ` - ${evaluation.error.message}` : ""}`);
    }
    lines.push("");
  }

  lines.push(
    "Note: this report reflects only the checks this scanner successfully evaluated. It is not a certification " +
      "that the target is secure."
  );

  return lines.join("\n");
}
