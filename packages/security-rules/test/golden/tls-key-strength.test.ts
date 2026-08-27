import { describe, expect, it } from "vitest";
import { tlsKeyStrengthRule } from "../../src/tls/key-strength.js";
import { makeHttpObservation, makeTarget } from "../helpers.js";

describe("TLS-KEY-001 (golden)", () => {
  it("is NOT_APPLICABLE when the final protocol is plain HTTP", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: { http: makeHttpObservation({ finalProtocol: "http:" }) }
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("reports acquisition failure when http itself was never observed", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "connection refused" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("reports acquisition failure (not a finding) when TLS inspection itself failed", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: { http: makeHttpObservation(), tlsError: { code: "NETWORK_ACQUISITION_FAILED", message: "handshake failed" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("reports UNKNOWN when tls is simply absent with no recorded error", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: { http: makeHttpObservation() }
    });
    expect(result.status).toBe("UNKNOWN");
    expect(result.findings).toEqual([]);
  });

  it("is FAILED (not a finding) when the handshake completed but no certificate was observed", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: { http: makeHttpObservation(), tls: { present: false } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("flags a sub-2048-bit RSA key", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "RSA", keyBits: 1024 }
      }
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("HIGH");
    expect(result.findings[0]!.confidence).toBe("HIGH");
    expect(result.findings[0]!.category).toBe("TLS");
    expect(result.findings[0]!.evidence).toMatchObject({ keyType: "RSA", keyBits: 1024, minimumExpectedBits: 2048 });
  });

  it("does not flag a 2048-bit RSA key (exactly at the minimum)", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "RSA", keyBits: 2048 }
      }
    });
    expect(result.findings).toEqual([]);
  });

  it("does not flag a 4096-bit RSA key", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "RSA", keyBits: 4096 }
      }
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a sub-224-bit EC key", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "EC", keyBits: 192 }
      }
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("HIGH");
    expect(result.findings[0]!.evidence).toMatchObject({ keyType: "EC", keyBits: 192, minimumExpectedBits: 224 });
  });

  it("does not flag a 256-bit EC key (P-256)", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "EC", keyBits: 256 }
      }
    });
    expect(result.findings).toEqual([]);
  });

  it("never flags a weakness when keyType is 'unknown', regardless of keyBits", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "unknown", keyBits: 128 }
      }
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("never flags a weakness when keyType is present but keyBits is missing", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "RSA" }
      }
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("never flags a weakness when keyType/keyBits are entirely absent (older captured observation shape)", () => {
    const result = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true }
      }
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("produces a stable fingerprint keyed by the algorithm family (RSA vs EC differ)", () => {
    const rsaResult = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "RSA", keyBits: 1024 }
      }
    });
    const ecResult = tlsKeyStrengthRule.evaluate({
      target: makeTarget(),
      observations: {
        http: makeHttpObservation(),
        tls: { present: true, authorized: true, hostnameMatch: true, keyType: "EC", keyBits: 192 }
      }
    });
    expect(rsaResult.findings[0]!.fingerprint).not.toBe(ecResult.findings[0]!.fingerprint);
  });

  it("is registered with the correct static metadata", () => {
    expect(tlsKeyStrengthRule.id).toBe("TLS-KEY-001");
    expect(tlsKeyStrengthRule.category).toBe("TLS");
    expect(tlsKeyStrengthRule.severity).toBe("HIGH");
  });
});
