import { describe, expect, it } from "vitest";
import { corpRule } from "../../src/headers/corp.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-CORP-001 (golden)", () => {
  it("flags a missing Cross-Origin-Resource-Policy header, at INFO", () => {
    const result = corpRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "INFO", confidence: "HIGH" });
  });

  it.each(["same-origin", "same-site", "cross-origin", "SAME-ORIGIN"])("does not flag a recognized value %s", (value) => {
    const result = corpRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "cross-origin-resource-policy": value } }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags an unrecognized value at LOW, distinct from missing", () => {
    const result = corpRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "cross-origin-resource-policy": "bogus-value" } }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "LOW", evidence: { observedValue: "bogus-value" } });
  });

  it("never reports a finding when acquisition failed", () => {
    const result = corpRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });
});
