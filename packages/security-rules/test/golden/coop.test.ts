import { describe, expect, it } from "vitest";
import { coopRule } from "../../src/headers/coop.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-COOP-001 (golden)", () => {
  it("flags a missing Cross-Origin-Opener-Policy header, at INFO", () => {
    const result = coopRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "INFO", confidence: "HIGH" });
  });

  it.each(["unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups", "SAME-ORIGIN"])(
    "does not flag a recognized value %s",
    (value) => {
      const result = coopRule.evaluate({
        target: makeTarget(),
        observations: makeObservations({ http: makeHttpObservation({ headers: { "cross-origin-opener-policy": value } }) })
      });
      expect(result.findings).toEqual([]);
    }
  );

  it("flags an unrecognized value at LOW, distinct from missing", () => {
    const result = coopRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "cross-origin-opener-policy": "bogus-value" } }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "LOW", evidence: { observedValue: "bogus-value" } });
  });

  it("never reports a finding when acquisition failed", () => {
    const result = coopRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });
});
