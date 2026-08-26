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

  it("passes with a CSP frame-ancestors 'none' directive", () => {
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "content-security-policy": "frame-ancestors 'none'" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("frame-ancestors matching is case-insensitive", () => {
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "content-security-policy": "Frame-Ancestors 'self'" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("a conflicting/duplicate XFO value ('DENY, SAMEORIGIN', Node's own comma-join of two headers) is treated conservatively as NOT clearly protective", () => {
    // Real browsers disagree on how to handle multiple/conflicting XFO
    // values (some pick the most restrictive, some ignore the header
    // entirely). Rather than guess a specific browser's behavior, the
    // scanner requires an UNAMBIGUOUS exact match to credit a defense - see
    // docs/HARDENING_REVIEW.md for the explicit rationale. This is a
    // conservative choice, not a parsing bug.
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "x-frame-options": "DENY, SAMEORIGIN" } })
      })
    });
    expect(result.findings).toHaveLength(1);
  });

  it("XFO present AND CSP frame-ancestors present together still produce exactly ONE finding-free result - one logical defense, not two independent checks", () => {
    const result = frameProtectionRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          headers: { "x-frame-options": "DENY", "content-security-policy": "frame-ancestors 'self'" }
        })
      })
    });
    expect(result.findings).toEqual([]);
  });
});
