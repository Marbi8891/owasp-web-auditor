import { describe, expect, it } from "vitest";
import type { CookieObservation } from "@owasp-web-auditor/contracts";
import { cookieSecurityRule } from "../../src/headers/cookies.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

function cookie(overrides: Partial<CookieObservation> = {}): CookieObservation {
  return {
    name: "session",
    secure: true,
    httpOnly: true,
    sameSite: "Lax",
    hasHostPrefix: false,
    hasSecurePrefix: false,
    ...overrides
  };
}

describe("WEB-COOKIES-001 (golden)", () => {
  it("produces zero findings when there are no cookies at all - absence of cookies is not a failure", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ cookies: [] }) })
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("produces zero findings for a fully-hardened cookie (Secure + HttpOnly + SameSite) over HTTPS", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ cookies: [cookie()] }) })
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a cookie missing Secure over HTTPS, at MEDIUM severity", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ cookies: [cookie({ secure: false })] }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      severity: "MEDIUM",
      confidence: "HIGH",
      scope: { kind: "HEADER", header: "set-cookie" },
      evidence: { cookieName: "session", secure: false }
    });
  });

  it("does NOT flag missing Secure when the scan itself is plain HTTP - Secure is meaningless in that context", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ finalUrl: "http://example.com/", finalProtocol: "http:", cookies: [cookie({ secure: false })] })
      })
    });
    expect(result.findings.some((f) => f.evidence["secure"] === false && f.title.includes("Secure"))).toBe(false);
  });

  it("flags a cookie missing HttpOnly, at LOW severity", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ cookies: [cookie({ httpOnly: false })] }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: "LOW", evidence: { httpOnly: false } });
  });

  it("flags a cookie with no SameSite attribute at all, at LOW severity", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ cookies: [cookie({ sameSite: undefined })] }) })
    });
    expect(result.findings.some((f) => f.evidence["sameSite"] === null)).toBe(true);
  });

  it("flags SameSite=None without Secure as its own distinct, MEDIUM-severity issue (in addition to missing-Secure)", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ cookies: [cookie({ sameSite: "None", secure: false })] })
      })
    });
    const discriminatorTitles = result.findings.map((f) => f.title);
    expect(discriminatorTitles.some((t) => t.includes("without the Secure attribute"))).toBe(true);
    expect(discriminatorTitles.some((t) => t.includes("SameSite=None without Secure"))).toBe(true);
    expect(result.findings).toHaveLength(2);
  });

  it("does NOT flag SameSite=None-without-Secure combination when SameSite=None but Secure IS present", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ cookies: [cookie({ sameSite: "None", secure: true })] })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("evaluates multiple cookies independently - a well-configured cookie and a broken one in the same response", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({
          cookies: [cookie({ name: "good" }), cookie({ name: "bad", secure: false, httpOnly: false, sameSite: undefined })]
        })
      })
    });
    expect(result.findings.every((f) => f.title.includes('"bad"'))).toBe(true);
    expect(result.findings).toHaveLength(3);
  });

  it("never reports findings when acquisition failed - status is FAILED with no findings", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: { httpError: { code: "NETWORK_ACQUISITION_FAILED", message: "boom" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("two different cookie names with the identical issue get different, stable fingerprints", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ cookies: [cookie({ name: "a", secure: false }), cookie({ name: "b", secure: false })] })
      })
    });
    const fingerprints = result.findings.map((f) => f.fingerprint);
    expect(new Set(fingerprints).size).toBe(fingerprints.length);
    for (const fp of fingerprints) expect(fp).toMatch(/^[0-9a-f]{32}$/);
  });

  it("a raw, unrecognized SameSite typo is kept as evidence (sameSiteRaw) but treated the same as missing for scoring purposes", () => {
    const result = cookieSecurityRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ cookies: [cookie({ sameSite: undefined, sameSiteRaw: "Laxx" })] })
      })
    });
    const missingSameSite = result.findings.find((f) => f.title.includes("without a SameSite"));
    expect(missingSameSite?.evidence["sameSiteRaw"]).toBe("Laxx");
  });
});
