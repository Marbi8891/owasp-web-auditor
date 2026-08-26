import { describe, expect, it } from "vitest";
import { hstsDeepRule } from "../../src/headers/hsts-deep.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

function withHsts(value: string) {
  return makeObservations({ http: makeHttpObservation({ headers: { "strict-transport-security": value } }) });
}

describe("WEB-HSTS-002 (golden)", () => {
  it("is NOT_APPLICABLE over plain HTTP", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ finalProtocol: "http:", headers: {} }) })
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("is NOT_APPLICABLE when HSTS is missing entirely - WEB-HSTS-001 already owns that gap", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: {} }) })
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("is NOT_APPLICABLE when max-age=0 (disabled) - WEB-HSTS-001 already owns that gap too", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=0")
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("is NOT_APPLICABLE when max-age is unparsable - same reasoning", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("includeSubDomains")
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("flags a valid policy missing includeSubDomains, at LOW", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=31536000")
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ ruleId: "WEB-HSTS-002", severity: "LOW" });
  });

  it("does not flag a valid policy that includes includeSubDomains and no preload", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=31536000; includeSubDomains")
    });
    expect(result.findings).toEqual([]);
  });

  it("flags preload declared with a too-short max-age, at INFO, in addition to missing-includesubdomains", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=15552000; preload")
    });
    const byDiscriminator = Object.fromEntries(result.findings.map((f) => [f.title, f]));
    expect(result.findings).toHaveLength(2);
    expect(Object.values(byDiscriminator).some((f) => f.severity === "LOW")).toBe(true);
    expect(Object.values(byDiscriminator).some((f) => f.severity === "INFO")).toBe(true);
  });

  it("flags preload declared with sufficient max-age but missing includeSubDomains", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=31536000; preload")
    });
    expect(result.findings).toHaveLength(2);
    expect(result.findings.map((f) => f.severity).sort()).toEqual(["INFO", "LOW"]);
  });

  it("does not flag preload eligibility when max-age and includeSubDomains both meet the minimum", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=31536000; includeSubDomains; preload")
    });
    expect(result.findings).toEqual([]);
  });

  it("does not flag preload eligibility at all when preload is not declared, even with a short max-age", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=15552000; includeSubDomains")
    });
    expect(result.findings).toEqual([]);
  });

  it("never reports a finding when acquisition failed", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("produces distinct, stable fingerprints for the two discriminators", () => {
    const result = hstsDeepRule.evaluate({
      target: makeTarget(),
      observations: withHsts("max-age=15552000; preload")
    });
    const fingerprints = result.findings.map((f) => f.fingerprint);
    expect(new Set(fingerprints).size).toBe(fingerprints.length);
  });
});
