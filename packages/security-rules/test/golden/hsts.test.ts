import { describe, expect, it } from "vitest";
import { hstsRule } from "../../src/headers/hsts.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-HSTS-001 (golden)", () => {
  it("is NOT_APPLICABLE over plain HTTP", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ finalProtocol: "http:" }) })
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("flags a missing HSTS header over HTTPS", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: {} }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "MEDIUM" });
  });

  it("flags max-age=0 as disabled", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "strict-transport-security": "max-age=0" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.evidence.maxAge).toBe(0);
  });

  it("flags a too-short max-age as LOW severity", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "strict-transport-security": "max-age=3600" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("LOW");
  });

  it("passes a sufficiently long max-age", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          headers: { "strict-transport-security": "max-age=31536000; includeSubDomains" }
        })
      })
    });
    expect(result.findings).toEqual([]);
  });
});
