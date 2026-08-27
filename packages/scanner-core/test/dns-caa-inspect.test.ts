import { describe, expect, it } from "vitest";
import { buildCaaLookupChain, inspectDnsCaa } from "../src/dns/inspect.js";
import { NetworkAcquisitionError } from "../src/errors.js";

/**
 * All lookups here use the injectable `resolveCaa` option (see
 * dns/inspect.ts's own doc comment) - never the real network, per this
 * project's own "automated tests never depend on the internet" rule.
 */
describe("buildCaaLookupChain (RFC 8659 parent-domain climb)", () => {
  it("climbs from a subdomain down to the registrable domain, inclusive", () => {
    expect(buildCaaLookupChain("www.example.com")).toEqual(["www.example.com", "example.com"]);
  });

  it("climbs through multiple subdomain levels", () => {
    expect(buildCaaLookupChain("a.b.c.example.com")).toEqual(["a.b.c.example.com", "b.c.example.com", "c.example.com", "example.com"]);
  });

  it("stops at the registrable domain itself with a single-entry chain", () => {
    expect(buildCaaLookupChain("example.com")).toEqual(["example.com"]);
  });

  it("respects a multi-label public suffix (e.g. co.uk) as the registrable-domain floor", () => {
    expect(buildCaaLookupChain("sub.example.co.uk")).toEqual(["sub.example.co.uk", "example.co.uk"]);
  });

  it("never climbs past the registrable domain into the public suffix itself", () => {
    const chain = buildCaaLookupChain("www.example.co.uk");
    expect(chain).not.toContain("co.uk");
    expect(chain).not.toContain("uk");
  });

  it("checks only the exact hostname for an unlisted/unparseable name (e.g. a bare single-label name)", () => {
    expect(buildCaaLookupChain("localhost")).toEqual(["localhost"]);
  });

  it("is case-insensitive and strips a trailing dot", () => {
    expect(buildCaaLookupChain("WWW.EXAMPLE.COM.")).toEqual(["www.example.com", "example.com"]);
  });
});

describe("inspectDnsCaa", () => {
  it("returns the CAA records found at the exact hostname without climbing further", async () => {
    const seen: string[] = [];
    const result = await inspectDnsCaa("www.example.com", 1000, {
      resolveCaa: async (name) => {
        seen.push(name);
        if (name === "www.example.com") return [{ critical: 0, issue: "letsencrypt.org" }];
        throw Object.assign(new Error("should not be queried"), { code: "ENODATA" });
      }
    });
    expect(seen).toEqual(["www.example.com"]);
    expect(result.checkedHostnames).toEqual(["www.example.com"]);
    expect(result.records).toEqual([{ critical: false, issue: "letsencrypt.org" }]);
  });

  it("climbs to the parent domain when the exact hostname has no CAA records (ENODATA)", async () => {
    const seen: string[] = [];
    const result = await inspectDnsCaa("www.example.com", 1000, {
      resolveCaa: async (name) => {
        seen.push(name);
        if (name === "example.com") return [{ critical: 1, issuewild: ";" }];
        throw Object.assign(new Error("no records"), { code: "ENODATA" });
      }
    });
    expect(seen).toEqual(["www.example.com", "example.com"]);
    expect(result.checkedHostnames).toEqual(["www.example.com", "example.com"]);
    expect(result.records).toEqual([{ critical: true, issuewild: ";" }]);
  });

  it("treats ENOTFOUND the same as ENODATA - keeps climbing rather than failing", async () => {
    const result = await inspectDnsCaa("www.example.com", 1000, {
      resolveCaa: async (name) => {
        if (name === "example.com") return [{ critical: 0, issue: "digicert.com" }];
        throw Object.assign(new Error("not found"), { code: "ENOTFOUND" });
      }
    });
    expect(result.records).toHaveLength(1);
  });

  it("returns an empty records array (a real, meaningful conclusion) when NOTHING in the chain publishes CAA", async () => {
    const result = await inspectDnsCaa("www.example.com", 1000, {
      resolveCaa: async () => {
        throw Object.assign(new Error("no records"), { code: "ENODATA" });
      }
    });
    expect(result.checkedHostnames).toEqual(["www.example.com", "example.com"]);
    expect(result.records).toEqual([]);
  });

  it("rejects with a NetworkAcquisitionError on a genuine DNS failure, never silently treating it as 'no records'", async () => {
    await expect(
      inspectDnsCaa("www.example.com", 1000, {
        resolveCaa: async () => {
          throw Object.assign(new Error("server failure"), { code: "SERVFAIL" });
        }
      })
    ).rejects.toThrow(NetworkAcquisitionError);
  });

  it("aborts immediately when the signal is already aborted", async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(
      inspectDnsCaa("example.com", 1000, { signal: controller.signal, resolveCaa: async () => [] })
    ).rejects.toThrow(/aborted/i);
  });

  it("never queries anything for a bare IPv4/IPv6 target (defensive - callers already skip this case)", async () => {
    const spy = { called: false };
    const result = await inspectDnsCaa("203.0.113.10", 1000, {
      resolveCaa: async () => {
        spy.called = true;
        return [];
      }
    });
    expect(spy.called).toBe(false);
    expect(result).toEqual({ checkedHostnames: [], records: [] });
  });
});
