import { describe, expect, it } from "vitest";
import { httpsRedirectRule } from "../../src/http/https-redirect.js";
import { makeHttpObservation, makeTarget } from "../helpers.js";

describe("WEB-HTTPS-001 (golden)", () => {
  it("flags plain HTTP that never upgrades", () => {
    const result = httpsRedirectRule.evaluate({
      target: makeTarget(),
      observations: {
        httpProbe: makeHttpObservation({
          requestedUrl: "http://example.com/",
          finalUrl: "http://example.com/",
          finalProtocol: "http:"
        })
      }
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("HIGH");
  });

  it("passes when the probe ends up on HTTPS", () => {
    const result = httpsRedirectRule.evaluate({
      target: makeTarget(),
      observations: {
        httpProbe: makeHttpObservation({
          requestedUrl: "http://example.com/",
          finalUrl: "https://example.com/",
          finalProtocol: "https:",
          redirects: [{ fromUrl: "http://example.com/", toUrl: "https://example.com/", statusCode: 301 }]
        })
      }
    });
    expect(result.findings).toEqual([]);
  });

  it("reports FAILED (never a finding) when the probe could not be acquired", () => {
    const result = httpsRedirectRule.evaluate({
      target: makeTarget(),
      observations: { httpProbeError: { code: "NETWORK_ACQUISITION_FAILED", message: "connection refused" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });
});
