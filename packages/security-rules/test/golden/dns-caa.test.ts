import { describe, expect, it } from "vitest";
import { dnsCaaRule } from "../../src/dns/caa.js";
import { makeTarget } from "../helpers.js";

describe("DNS-CAA-001 (golden)", () => {
  it("is NOT_APPLICABLE when the target hostname is an IPv4 literal", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget({ hostname: "203.0.113.10" }),
      observations: {}
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("is NOT_APPLICABLE when the target hostname is an IPv6 literal", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget({ hostname: "2001:db8::1" }),
      observations: {}
    });
    expect(result.status).toBe("NOT_APPLICABLE");
    expect(result.findings).toEqual([]);
  });

  it("reports acquisition failure (not a finding) when the CAA lookup itself failed", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget(),
      observations: { dnsCaaError: { code: "DNS_RESOLUTION_FAILED", message: "CAA lookup for \"example.com\" failed: SERVFAIL" } }
    });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });

  it("reports UNKNOWN when dnsCaa is simply absent with no recorded error", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget(),
      observations: {}
    });
    expect(result.status).toBe("UNKNOWN");
    expect(result.findings).toEqual([]);
  });

  it("does not flag a domain that publishes a CAA record at its exact hostname", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget(),
      observations: {
        dnsCaa: { checkedHostnames: ["example.com"], records: [{ critical: false, issue: "letsencrypt.org" }] }
      }
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toEqual([]);
  });

  it("does not flag a subdomain whose CAA record was found further up the parent-domain climb", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget({ hostname: "www.example.com" }),
      observations: {
        dnsCaa: {
          checkedHostnames: ["www.example.com", "example.com"],
          records: [{ critical: false, issue: "digicert.com" }]
        }
      }
    });
    expect(result.findings).toEqual([]);
  });

  it("flags a domain with no CAA record found anywhere in the applicable chain", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget({ hostname: "www.example.com" }),
      observations: {
        dnsCaa: { checkedHostnames: ["www.example.com", "example.com"], records: [] }
      }
    });
    expect(result.status).toBe("EVALUATED");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe("LOW");
    expect(result.findings[0]!.confidence).toBe("HIGH");
    expect(result.findings[0]!.category).toBe("DNS");
    expect(result.findings[0]!.evidence).toMatchObject({ checkedHostnames: ["www.example.com", "example.com"] });
  });

  it("never includes CAA record VALUES in evidence, only the checked hostname chain", () => {
    const result = dnsCaaRule.evaluate({
      target: makeTarget(),
      observations: { dnsCaa: { checkedHostnames: ["example.com"], records: [] } }
    });
    expect(JSON.stringify(result.findings[0]!.evidence)).not.toContain("issue");
  });

  it("produces a stable, deterministic fingerprint for the same hostname", () => {
    const observations = { dnsCaa: { checkedHostnames: ["example.com"], records: [] } };
    const first = dnsCaaRule.evaluate({ target: makeTarget(), observations });
    const second = dnsCaaRule.evaluate({ target: makeTarget(), observations });
    expect(first.findings[0]!.fingerprint).toBe(second.findings[0]!.fingerprint);
  });

  it("is registered with the correct static metadata", () => {
    expect(dnsCaaRule.id).toBe("DNS-CAA-001");
    expect(dnsCaaRule.category).toBe("DNS");
    expect(dnsCaaRule.severity).toBe("LOW");
  });
});
