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
  lines.push(`Security score: ${result.score.value}/100`);
  lines.push(`Coverage: ${Math.round(result.score.coverage * 100)}%`);
  lines.push(`Scan status: ${result.status}`);
  lines.push("");

  for (const severity of SEVERITY_ORDER) {
    lines.push(`${severity.padEnd(10)}${counts[severity]}`);
  }
  lines.push("");

  if (result.findings.length === 0) {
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
