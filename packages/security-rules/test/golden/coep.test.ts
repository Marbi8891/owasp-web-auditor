import { describe, expect, it } from "vitest";
import { coepRule } from "../../src/headers/coep.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-COEP-001 (golden)", () => {
  it("flags a missing Cross-Origin-Embedder-Policy header, at INFO", () => {
    const result = coepRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "INFO", confidence: "HIGH" });
  });

  it.each(["unsafe-none", "require-corp", "credentialless", "REQUIRE-CORP"])("does not flag a recognized value %s", (value) => {
    const result = coepRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "cross-origin-embedder-policy": value } }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags an unrecognized value at LOW, distinct from missing", () => {
    const result = coepRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "cross-origin-embedder-policy": "bogus-value" } }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "LOW", evidence: { observedValue: "bogus-value" } });
  });

  it("never reports a finding when acquisition failed", () => {
    const result = coepRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });
});
