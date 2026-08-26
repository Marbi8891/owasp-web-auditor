import { describe, expect, it } from "vitest";
import { redirectQualityRule } from "../../src/http/redirect-quality.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-REDIRECT-001 (golden)", () => {
  it("does not flag a short, all-HTTPS chain", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          redirects: [{ fromUrl: "https://example.com/", toUrl: "https://example.com/home", statusCode: 301 }]
        })
      })
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("does not flag an HTTP-to-HTTPS upgrade (that's the desired direction)", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          requestedUrl: "http://example.com/",
          redirects: [{ fromUrl: "http://example.com/", toUrl: "https://example.com/", statusCode: 301 }]
        })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a mid-chain HTTPS-to-HTTP downgrade, at HIGH", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          redirects: [
            { fromUrl: "https://example.com/", toUrl: "https://example.com/step2", statusCode: 302 },
            { fromUrl: "https://example.com/step2", toUrl: "http://example.com/oops", statusCode: 302 }
          ]
        })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: "WEB-REDIRECT-001",
      severity: "HIGH",
      confidence: "HIGH",
      evidence: { hopIndex: 1, fromUrl: "https://example.com/step2", toUrl: "http://example.com/oops" }
    });
  });

  it("flags each distinct downgrade hop separately, with distinct fingerprints", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          redirects: [
            { fromUrl: "https://a.example.com/", toUrl: "http://b.example.com/", statusCode: 302 },
            { fromUrl: "http://b.example.com/", toUrl: "https://c.example.com/", statusCode: 302 },
            { fromUrl: "https://c.example.com/", toUrl: "http://d.example.com/", statusCode: 302 }
          ]
        })
      })
    });
    const downgrades = result.findings.filter((f) => f.title.includes("downgrade"));
    expect(downgrades).toHaveLength(2);
    expect(new Set(downgrades.map((f) => f.fingerprint)).size).toBe(2);
  });

  it("does not flag a chain under the long-chain threshold (2 hops)", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          redirects: [
            { fromUrl: "https://example.com/", toUrl: "https://example.com/a", statusCode: 301 },
            { fromUrl: "https://example.com/a", toUrl: "https://example.com/b", statusCode: 301 }
          ]
        })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a chain at the long-chain threshold (3 hops), at INFO", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          redirects: [
            { fromUrl: "https://example.com/", toUrl: "https://example.com/a", statusCode: 301 },
            { fromUrl: "https://example.com/a", toUrl: "https://example.com/b", statusCode: 301 },
            { fromUrl: "https://example.com/b", toUrl: "https://example.com/c", statusCode: 301 }
          ]
        })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "INFO" });
    expect(result.findings[0]?.evidence.hopCount).toBe(3);
  });

  it("does not flag a cross-host redirect on its own, however many hosts are involved", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          redirects: [
            { fromUrl: "https://marketing.example.com/", toUrl: "https://app.example.net/", statusCode: 301 }
          ]
        })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("evaluates httpProbe's chain separately when it differs from http's own chain", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation({ redirects: [] }),
        httpProbe: makeHttpObservation({
          requestedUrl: "http://example.com/",
          finalUrl: "http://example.com/oops",
          finalProtocol: "http:",
          redirects: [
            { fromUrl: "http://example.com/", toUrl: "https://example.com/mid", statusCode: 301 },
            { fromUrl: "https://example.com/mid", toUrl: "http://example.com/oops", statusCode: 301 }
          ]
        })
      }
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.scope).toEqual({ kind: "ORIGIN", origin: "http://example.com" });
  });

  it("does NOT double-report when httpProbe is the identical chain as http (same requestedUrl)", () => {
    const shared = makeHttpObservation({
      requestedUrl: "http://example.com/",
      redirects: [
        { fromUrl: "http://example.com/", toUrl: "https://example.com/mid", statusCode: 301 },
        { fromUrl: "https://example.com/mid", toUrl: "http://example.com/oops", statusCode: 301 }
      ]
    });
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: { http: shared, httpProbe: shared }
    });
    // Exactly one downgrade finding, not two - httpProbe is skipped because
    // its requestedUrl matches http's.
    expect(result.findings).toHaveLength(1);
  });

  it("never reports a finding when BOTH acquisitions failed", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("still evaluates when only httpProbe is available (http acquisition failed)", () => {
    const result = redirectQualityRule.evaluate({
      target: makeTarget(),
      observations: {
        httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" },
        httpProbe: makeHttpObservation({
          requestedUrl: "http://example.com/",
          redirects: [{ fromUrl: "https://example.com/", toUrl: "http://example.com/oops", statusCode: 302 }]
        })
      }
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toHaveLength(1);
  });

  it("is deterministic: same input -> same fingerprint", () => {
    const observations = makeObservations({
      http: makeHttpObservation({
        redirects: [{ fromUrl: "https://example.com/", toUrl: "http://example.com/oops", statusCode: 302 }]
      })
    });
    const a = redirectQualityRule.evaluate({ target: makeTarget(), observations }).findings[0]!.fingerprint;
    const b = redirectQualityRule.evaluate({ target: makeTarget(), observations }).findings[0]!.fingerprint;
    expect(a).toBe(b);
  });
});
