import { describe, expect, it } from "vitest";
import { tlsCertificateRule } from "../../src/tls/cert.js";
import { makeHttpObservation, makeTarget } from "../helpers.js";

describe("TLS-CERT-001 (golden)", () => {
  it("is NOT_APPLICABLE when the final protocol is plain HTTP", () => {
    const result = tlsCertificateRule.evaluate({
      target: makeTarget(),
      observations: { http: makeHttpObservation({ finalProtocol: "http:" }) }
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("flags a certificate that failed standard validation", () => {
    const result = tlsCertificateRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: false, authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT", hostnameMatch: true }
      }
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("HIGH");
  });

  it("flags a hostname mismatch", () => {
    const result = tlsCertificateRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: false, subject: "CN=other.example" }
      }
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("HIGH");
  });

  it("flags a certificate expiring within 14 days as MEDIUM", () => {
    const result = tlsCertificateRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, daysUntilExpiration: 5 }
      }
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("MEDIUM");
  });

  it("flags a certificate expiring within 30 days as LOW", () => {
    const result = tlsCertificateRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, daysUntilExpiration: 25 }
      }
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("LOW");
  });

  it("passes a healthy, long-lived certificate", () => {
    const result = tlsCertificateRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, daysUntilExpiration: 200 }
      }
    });
    expect(result.findings).toEqual([]);
  });

  it("never claims a finding when TLS inspection itself failed", () => {
    const result = tlsCertificateRule.evaluate({
      target: makeTarget(),
      observations: { http: makeHttpObservation(), tlsError: { code: "NETWORK_ACQUISITION_FAILED", message: "handshake failed" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });
});
