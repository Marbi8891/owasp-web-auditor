import { describe, expect, it } from "vitest";
import { nosniffRule } from "../../src/headers/nosniff.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-NOSNIFF-001 (golden)", () => {
  it("flags a missing header", () => {
    const result = nosniffRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "LOW", evidence: { observed: null } });
  });

  it("flags an incorrect value", () => {
    const result = nosniffRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "x-content-type-options": "sniff" } }) })
    });
    expect(result.findings).toHaveLength(1);
  });

  it("passes 'nosniff' (case-insensitive)", () => {
    const result = nosniffRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "x-content-type-options": "NoSniff" } }) })
    });
    expect(result.findings).toEqual([]);
  });
});
