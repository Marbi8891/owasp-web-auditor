import { describe, expect, it } from "vitest";
import type { ScanResult } from "@owasp-web-auditor/contracts";
import { formatHuman } from "../src/format-human.js";
import { formatJson } from "../src/format-json.js";

function makeResult(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    target: { input: "https://example.com", origin: "https://example.com", protocol: "https:", hostname: "example.com", port: 443 },
    startedAt: "2026-01-01T00:00:00.000Z",
    completedAt: "2026-01-01T00:00:01.000Z",
    status: "COMPLETED",
    scannerVersion: "0.1.0",
    rulesetVersion: "1.0.0",
    scoringVersion: "1",
    evaluations: [{ ruleId: "WEB-CSP-001", ruleVersion: 1, status: "EVALUATED" }],
    findings: [],
    score: { value: 100, startingScore: 100, coverage: 1, penalties: [], ignoredLowConfidenceFindings: 0, scoringVersion: 1 },
    ...overrides
  };
}

describe("formatJson", () => {
  it("produces valid, parseable JSON with no extra text", () => {
    const json = formatJson(makeResult());
    expect(() => JSON.parse(json)).not.toThrow();
    expect(JSON.parse(json).score.value).toBe(100);
  });
});

describe("formatHuman", () => {
  it("never claims the target 'is secure'", () => {
    const text = formatHuman(makeResult());
    expect(text.toLowerCase()).not.toMatch(/this site is secure/);
    expect(text).toContain("No findings were detected within the checks successfully evaluated");
  });

  it("includes the score and coverage", () => {
    const text = formatHuman(makeResult());
    expect(text).toContain("Security score: 100/100");
    expect(text).toContain("Coverage: 100%");
  });

  it("SECURITY INVARIANT: a 0%-coverage scan (all checks failed) never shows a bare '100/100' - that would look like a clean bill of health", () => {
    const result = makeResult({
      status: "FAILED",
      evaluations: [
        { ruleId: "WEB-CSP-001", ruleVersion: 1, status: "FAILED", error: { code: "NETWORK_ACQUISITION_FAILED", message: "connection refused" } }
      ],
      findings: [],
      score: { value: 100, startingScore: 100, coverage: 0, penalties: [], ignoredLowConfidenceFindings: 0, scoringVersion: 1 }
    });
    const text = formatHuman(result);
    expect(text).not.toMatch(/Security score:\s*100\/100/);
    expect(text).not.toContain("No findings were detected");
    expect(text.toLowerCase()).toContain("not available");
    expect(text.toLowerCase()).not.toMatch(/this site is secure/);
  });

  it("a partial-coverage scan still shows the numeric score alongside coverage - only the 0%-coverage case gets the special treatment", () => {
    const result = makeResult({
      status: "PARTIAL",
      score: { value: 100, startingScore: 100, coverage: 0.5, penalties: [], ignoredLowConfidenceFindings: 0, scoringVersion: 1 }
    });
    const text = formatHuman(result);
    expect(text).toContain("Security score: 100/100");
    expect(text).toContain("Coverage: 50%");
  });

  it("lists findings with severity, evidence and remediation", () => {
    const result = makeResult({
      findings: [
        {
          ruleId: "WEB-CSP-001",
          ruleVersion: 1,
          fingerprint: "deadbeef",
          title: "Content-Security-Policy missing",
          category: "HEADERS",
          severity: "MEDIUM",
          confidence: "HIGH",
          scope: { kind: "HEADER", origin: "https://example.com", header: "content-security-policy" },
          evidence: { header: "content-security-policy", observed: false },
          technicalImpact: "impact",
          businessExplanation: "business",
          remediation: { summary: "Add a CSP header." },
          references: []
        }
      ]
    });
    const text = formatHuman(result);
    expect(text).toContain("[MEDIUM] Content-Security-Policy missing");
    expect(text).toContain("Add a CSP header.");
  });
});
