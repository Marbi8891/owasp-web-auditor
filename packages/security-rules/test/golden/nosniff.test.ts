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

  it("passes with surrounding whitespace", () => {
    const result = nosniffRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "x-content-type-options": "  nosniff  " } }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a duplicate-header comma-joined value ('nosniff, nosniff') as incorrect - this matches real browsers, not a scanner bug", () => {
    // Per the Fetch spec's nosniff check (https://fetch.spec.whatwg.org/#x-content-type-options-header),
    // header values are combined with ", " before the EXACT-match comparison
    // against "nosniff" - so even two IDENTICAL headers fail the check in a
    // real, spec-conformant browser. Flagging this is the security-accurate
    // behavior, even though "the site clearly meant nosniff" reads as
    // surprising at a glance - see docs/HARDENING_REVIEW.md.
    const result = nosniffRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "x-content-type-options": "nosniff, nosniff" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.evidence.observed).toBe("nosniff, nosniff");
  });
});
