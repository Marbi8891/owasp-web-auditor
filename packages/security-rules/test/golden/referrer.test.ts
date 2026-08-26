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

  it("a fallback list ending in a STRICT value is NOT weak, even though 'unsafe-url' appears earlier (last-recognized-token-wins, per the Referrer Policy spec)", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "referrer-policy": "unsafe-url, strict-origin-when-cross-origin" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("a fallback list ending in 'unsafe-url' IS weak (the later, more modern token in a real fallback list is meant to come first for old browsers, but here it resolves to the last-listed, weakest one)", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "referrer-policy": "strict-origin-when-cross-origin, unsafe-url" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.evidence.effectivePolicy).toBe("unsafe-url");
  });

  it("whitespace and case variations resolve the same as the canonical token", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "referrer-policy": "  Strict-Origin  " } }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("an entirely unrecognized value is flagged as 'invalid', distinct from 'missing'", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "referrer-policy": "banana" } }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.fingerprint).not.toBe(
      referrerPolicyRule.evaluate({ target: makeTarget(), observations: makeObservations() }).findings[0]!.fingerprint
    );
  });

  it("an empty-string header value is treated as missing, not crashed on", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "referrer-policy": "" } }) })
    });
    expect(result.findings).toHaveLength(1);
  });

  it("stray commas / empty tokens between real values never crash and never mask the resolved policy", () => {
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "referrer-policy": ",,no-referrer,," } }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("a duplicate-header comma-joined value (Node's own dedup behavior) is walked token-by-token like any other list", () => {
    // Simulates what Node's http layer hands us when a server sends TWO
    // Referrer-Policy headers - Node joins them with ", " before our code
    // ever sees the value (see fixtures/server.ts and header-dedup.test.ts
    // for the real-socket proof of this).
    const result = referrerPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "referrer-policy": "no-referrer, unsafe-url" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.evidence.effectivePolicy).toBe("unsafe-url");
  });
});
