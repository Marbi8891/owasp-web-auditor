import { describe, expect, it } from "vitest";
import { corsRule } from "../../src/headers/cors.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-CORS-001 (golden)", () => {
  it("does not flag a response with no CORS headers at all", () => {
    const result = corsRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("does not flag a wildcard Access-Control-Allow-Origin alone (no credentials)", () => {
    const result = corsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "access-control-allow-origin": "*" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("does not flag Access-Control-Allow-Credentials: true alone (no Access-Control-Allow-Origin)", () => {
    const result = corsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "access-control-allow-credentials": "true" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("does not flag a fixed, specific origin combined with credentials (not a wildcard)", () => {
    const result = corsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          headers: {
            "access-control-allow-origin": "https://trusted-partner.example",
            "access-control-allow-credentials": "true"
          }
        })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a literal wildcard Access-Control-Allow-Origin combined with Access-Control-Allow-Credentials: true", () => {
    const result = corsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          headers: { "access-control-allow-origin": "*", "access-control-allow-credentials": "true" }
        })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: "WEB-CORS-001",
      severity: "LOW",
      confidence: "HIGH",
      evidence: { accessControlAllowOrigin: "*", accessControlAllowCredentials: "true" }
    });
  });

  it.each(["True", "TRUE", " true "])(
    "still flags when Access-Control-Allow-Credentials is case/whitespace-varied (%s)",
    (value) => {
      const result = corsRule.evaluate({
        target: makeTarget(),
        observations: makeObservations({
          http: makeHttpObservation({
            headers: { "access-control-allow-origin": "*", "access-control-allow-credentials": value }
          })
        })
      });
      expect(result.findings).toHaveLength(1);
    }
  );

  it("does not flag Access-Control-Allow-Credentials: false alongside a wildcard origin", () => {
    const result = corsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          headers: { "access-control-allow-origin": "*", "access-control-allow-credentials": "false" }
        })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("produces a stable fingerprint independent of scan run", () => {
    const observations = makeObservations({
      http: makeHttpObservation({
        headers: { "access-control-allow-origin": "*", "access-control-allow-credentials": "true" }
      })
    });
    const first = corsRule.evaluate({ target: makeTarget(), observations });
    const second = corsRule.evaluate({ target: makeTarget(), observations });
    expect(first.findings[0]?.fingerprint).toBe(second.findings[0]?.fingerprint);
  });

  it("never reports a finding when acquisition failed", () => {
    const result = corsRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });
});
