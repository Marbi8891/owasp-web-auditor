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

  it("a HUGE max-age passes cleanly, no overflow/NaN behavior", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "strict-transport-security": "max-age=99999999999999" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("a quoted max-age value (max-age=\"31536000\") is parsed the same as unquoted", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "strict-transport-security": 'max-age="31536000"' } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("a malformed/unparsable max-age (e.g. negative) is treated conservatively as incomplete, never crashes, never silently passes", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "strict-transport-security": "max-age=-1" } })
      })
    });
    expect(result.findings).toHaveLength(1);
  });

  it("a max-age with no digits at all (garbage value) is treated the same as missing/incomplete, not a crash", () => {
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "strict-transport-security": "includeSubDomains" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.evidence.maxAge).toBe(-1);
  });

  it("when a server sends TWO Strict-Transport-Security headers, Node comma-joins them and only the FIRST max-age governs (matches RFC 6797 8.1: process only the first STS header field)", () => {
    // Node's own dedup semantics for this header (real-socket proof in
    // header-dedup.test.ts): duplicate STS headers are comma-joined, e.g.
    // "max-age=0, max-age=31536000" - our regex takes the leftmost match,
    // which happens to line up with "only the first field" per the RFC.
    const result = hstsRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "strict-transport-security": "max-age=0, max-age=31536000" } })
      })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.evidence.maxAge).toBe(0);
  });
});
