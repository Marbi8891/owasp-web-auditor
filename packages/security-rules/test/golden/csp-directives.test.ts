import { describe, expect, it } from "vitest";
import { cspDirectivesRule } from "../../src/headers/csp-directives.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

function withCsp(value: string) {
  return makeObservations({ http: makeHttpObservation({ headers: { "content-security-policy": value } }) });
}

describe("WEB-CSP-003 (golden)", () => {
  it("is NOT_APPLICABLE when no CSP is present at all", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: {} }) })
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("flags base-uri and form-action (no fallback) but not object-src (covered by default-src fallback)", () => {
    // default-src covers object-src's fallback, but base-uri/form-action have
    // no fallback at all - default-src alone still leaves object-src
    // restricted (via fallback) but base-uri/form-action wide open.
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'self'")
    });
    const discriminators = result.findings.map((f) => f.title).sort();
    expect(discriminators).toEqual([
      "CSP does not restrict base-uri",
      "CSP does not restrict form-action"
    ]);
  });

  it("flags missing object-src when there is no default-src fallback either", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: withCsp("script-src 'self'; base-uri 'self'; form-action 'self'")
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ title: "CSP does not restrict object-src (or default-src fallback)" });
  });

  it("does not flag object-src when default-src provides a non-wildcard fallback", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'self'; base-uri 'self'; form-action 'self'")
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a bare wildcard object-src even when explicitly declared", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'self'; object-src *; base-uri 'self'; form-action 'self'")
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.evidence).toMatchObject({ directive: "object-src", observed: "*" });
  });

  it("does not flag a fully hardened policy with all three directives restricted", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'")
    });
    expect(result.findings).toEqual([]);
  });

  it("does not overlap with WEB-FRAME-001's frame-ancestors coverage - never reports anything about frame-ancestors", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'")
    });
    expect(result.findings.some((f) => f.title.toLowerCase().includes("frame"))).toBe(false);
  });

  it("never reports a finding when acquisition failed", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("produces distinct, stable fingerprints per missing directive", () => {
    const result = cspDirectivesRule.evaluate({
      target: makeTarget(),
      observations: withCsp("default-src 'self'")
    });
    const fingerprints = result.findings.map((f) => f.fingerprint);
    expect(new Set(fingerprints).size).toBe(fingerprints.length);
  });
});
