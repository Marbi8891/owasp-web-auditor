import { describe, expect, it } from "vitest";
import { cspMissingRule } from "../../src/headers/csp.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-CSP-001 (golden)", () => {
  it("flags a missing CSP header", () => {
    const result = cspMissingRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: {} }) })
    });

    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: "WEB-CSP-001",
      severity: "MEDIUM",
      confidence: "HIGH",
      scope: { kind: "HEADER", origin: "https://example.com", header: "content-security-policy" },
      evidence: { header: "content-security-policy", observed: false }
    });
    expect(result.findings[0]!.fingerprint).toMatch(/^[0-9a-f]{32}$/);
  });

  it("does not flag a present CSP header", () => {
    const result = cspMissingRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "content-security-policy": "default-src 'self'" } })
      })
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("never reports 'missing' when acquisition failed - status is FAILED with no findings", () => {
    const result = cspMissingRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("a Content-Security-Policy-Report-Only header does NOT satisfy this rule - report-only is not enforced", () => {
    // getHeaderValue looks up the exact key "content-security-policy"; Node
    // (and every HTTP layer) keeps "content-security-policy-report-only" as
    // a genuinely separate header, so this is really just confirming there
    // is no accidental key-prefix confusion anywhere in the lookup path.
    const result = cspMissingRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "content-security-policy-report-only": "default-src 'self'" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.evidence).toEqual({ header: "content-security-policy", observed: false });
  });

  it("a whitespace-only CSP value is treated as missing, not as present-but-empty", () => {
    const result = cspMissingRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "content-security-policy": "   " } }) })
    });
    expect(result.findings).toHaveLength(1);
  });

  it("a duplicate-header comma-joined value (Node's own dedup, see header-dedup.test.ts) still counts as present", () => {
    const result = cspMissingRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          headers: { "content-security-policy": "default-src 'self', script-src 'self' https://cdn.example" }
        })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("is deterministic: same input -> same fingerprint", () => {
    const context = {
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: {} }) })
    };
    const a = cspMissingRule.evaluate(context).findings[0]!.fingerprint;
    const b = cspMissingRule.evaluate(context).findings[0]!.fingerprint;
    expect(a).toBe(b);
  });
});
