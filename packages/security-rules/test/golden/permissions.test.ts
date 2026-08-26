import { describe, expect, it } from "vitest";
import { permissionsPolicyRule } from "../../src/headers/permissions.js";
import { makeHttpObservation, makeObservations, makeTarget } from "../helpers.js";

describe("WEB-PERMISSIONS-001 (golden)", () => {
  it("flags a missing header at INFO severity", () => {
    const result = permissionsPolicyRule.evaluate({ target: makeTarget(), observations: makeObservations() });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("INFO");
  });

  it("passes when any non-empty policy is present", () => {
    const result = permissionsPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({
        http: makeHttpObservation({ headers: { "permissions-policy": "geolocation=()" } })
      })
    });
    expect(result.findings).toEqual([]);
  });

  it("a whitespace-only value is treated as missing, not present-but-empty", () => {
    const result = permissionsPolicyRule.evaluate({
      target: makeTarget(),
      observations: makeObservations({ http: makeHttpObservation({ headers: { "permissions-policy": "   " } }) })
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("INFO");
  });
});
