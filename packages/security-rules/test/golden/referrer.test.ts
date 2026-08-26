import { describe, expect, it } from "vitest";
import { referrerPolicyRule } from "../../src/headers/referrer.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-REFERRER-001 (golden)", () => {
  it("flags a missing header", () => {
    const result = referrerPolicyRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("LOW");
  });

  it("flags 'unsafe-url' as clearly weak", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "referrer-policy": "unsafe-url" } }) })
    });
    expect(result.findings).toHaveLength(1);
  });

  it("passes strict-origin-when-cross-origin", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "referrer-policy": "strict-origin-when-cross-origin" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("passes no-referrer", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "referrer-policy": "no-referrer" } }) })
    });
    expect(result.findings).toEqual([]);
  });
});
