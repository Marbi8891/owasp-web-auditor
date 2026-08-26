import { describe, expect, it } from "vitest";
import { cspUnsafeScriptRule } from "../../src/headers/csp-unsafe-script.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

function withCsp(value: string) {
  return makeObservations({ http: makeHttpObservation({ headers: { "content-security-policy": value } }) });
}

describe("WEB-CSP-002 (golden)", () => {
  it("is NOT_APPLICABLE when no CSP is present at all - WEB-CSP-001 already owns that gap", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: {} }) })
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("does not flag a strict script-src", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'self'; script-src 'self' https://cdn.example")
    });
    expect(result.findings).toEqual([]);
  });

  it("flags 'unsafe-eval' in script-src", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src 'self' 'unsafe-eval'")
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ ruleId: "WEB-CSP-002", severity: "MEDIUM", confidence: "HIGH" });
  });

  it("flags a bare wildcard source in script-src", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src *")
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.evidence).toMatchObject({ sourceTokens: "*" });
  });

  it("does NOT flag a wildcard subdomain source (*.cdn.example) - that is a legitimate, narrower pattern", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src 'self' *.cdn.example")
    });
    expect(result.findings).toEqual([]);
  });

  it("flags 'unsafe-inline' with no nonce/hash fallback", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src 'self' 'unsafe-inline'")
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ title: expect.stringContaining("unsafe-inline") });
  });

  it("does NOT flag 'unsafe-inline' when a nonce is also present - browsers ignore unsafe-inline in that case", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src 'self' 'unsafe-inline' 'nonce-abc123'")
    });
    expect(result.findings).toEqual([]);
  });

  it("does NOT flag 'unsafe-inline' when a hash source is also present", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src 'self' 'unsafe-inline' 'sha256-abc123'")
    });
    expect(result.findings).toEqual([]);
  });

  it("does NOT flag a miscased keyword ('Unsafe-Inline') - browsers don't honor it either, so it isn't the dangerous keyword", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src 'self' 'Unsafe-Inline'")
    });
    expect(result.findings).toEqual([]);
  });

  it("falls back to default-src when script-src is not declared", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'unsafe-eval'")
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.evidence).toMatchObject({ effectiveDirective: "default-src" });
  });

  it("can report multiple distinct findings at once (unsafe-eval AND wildcard together)", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src * 'unsafe-eval'")
    });
    expect(result.findings.map((f) => f.title).sort()).toEqual(
      [
        "CSP script directive allows 'unsafe-eval'",
        "CSP script directive allows a bare wildcard source"
      ].sort()
    );
  });

  it("never reports a finding when acquisition failed", () => {
    const result = cspUnsafeScriptRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("is deterministic: same input -> same fingerprint", () => {
    const observations = withCsp("script-src 'unsafe-eval'");
    const a = cspUnsafeScriptRule.evaluate({ target: makeTarget(), observations }).findings[0]!.fingerprint;
    const b = cspUnsafeScriptRule.evaluate({ target: makeTarget(), observations }).findings[0]!.fingerprint;
    expect(a).toBe(b);
  });
});
