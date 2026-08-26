import { describe, expect, it } from "vitest";
import { frameProtectionRule } from "../../src/headers/frame.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-FRAME-001 (golden)", () => {
  it("flags neither XFO nor CSP frame-ancestors present", () => {
    const result = frameProtectionRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "MEDIUM", scope: { kind: "ORIGIN" } });
  });

  it("passes with X-Frame-Options: DENY", () => {
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "x-frame-options": "DENY" } }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("passes with X-Frame-Options: SAMEORIGIN", () => {
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "x-frame-options": "sameorigin" } }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("passes with a CSP frame-ancestors directive, even without XFO", () => {
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "content-security-policy": "default-src 'self'; frame-ancestors 'self'" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags an invalid/legacy XFO value with no CSP fallback", () => {
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "x-frame-options": "ALLOW-FROM https://x" } }) })
    });
    expect(result.findings).toHaveLength(1);
  });
});
