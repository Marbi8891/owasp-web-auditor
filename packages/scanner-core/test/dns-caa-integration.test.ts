import dns from "node:dns";
import { afterEach, describe, expect, it, vi } from "vitest";
import { collectObservations } from "../src/observations/collect.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { normalizeTarget } from "../src/target/normalize.js";

/**
 * Proves `collectObservations` wires the V1.4.1 CAA lookup in correctly:
 * independent of HTTP/TLS outcome, and skipped entirely for a bare IP
 * literal target. `dns.promises.resolveCaa`/`dns.promises.lookup` are
 * mocked throughout - this suite never touches the real network or a
 * fixture server, per this project's "tests never depend on the internet"
 * rule (the DNS-rebinding suite uses the same `vi.spyOn(dns.promises, ...)`
 * pattern for the same reason).
 */
describe("DNS-CAA observation wiring (V1.4.1)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("performs a CAA lookup for a non-IP target hostname, independent of HTTP outcome", async () => {
    vi.spyOn(dns.promises, "lookup").mockImplementation(async () => {
      throw Object.assign(new Error("no address"), { code: "ENOTFOUND" });
    });
    const resolveCaaSpy = vi.spyOn(dns.promises, "resolveCaa").mockImplementation(async (name) => {
      if (name === "caa-wiring-test.example") return [{ critical: 0, issue: "letsencrypt.org" }];
      throw Object.assign(new Error("no records"), { code: "ENODATA" });
    });

    const target = normalizeTarget("https://caa-wiring-test.example/");
    const observations = await collectObservations(target, DEFAULT_LIMITS);

    // HTTP acquisition failed (DNS lookup was mocked to fail) - proves the
    // CAA observation below did NOT depend on HTTP/TLS having succeeded.
    expect(observations.httpError).toBeDefined();
    expect(observations.tls).toBeUndefined();

    expect(observations.dnsCaa).toEqual({
      checkedHostnames: ["caa-wiring-test.example"],
      records: [{ critical: false, issue: "letsencrypt.org" }]
    });
    expect(observations.dnsCaaError).toBeUndefined();
    expect(resolveCaaSpy).toHaveBeenCalledWith("caa-wiring-test.example");
  });

  it("records dnsCaaError (never a fabricated empty result) when the CAA lookup itself fails", async () => {
    vi.spyOn(dns.promises, "lookup").mockImplementation(async () => {
      throw Object.assign(new Error("no address"), { code: "ENOTFOUND" });
    });
    vi.spyOn(dns.promises, "resolveCaa").mockImplementation(async () => {
      throw Object.assign(new Error("server failure"), { code: "SERVFAIL" });
    });

    const target = normalizeTarget("https://caa-failure-test.example/");
    const observations = await collectObservations(target, DEFAULT_LIMITS);

    expect(observations.dnsCaa).toBeUndefined();
    expect(observations.dnsCaaError).toBeDefined();
    expect(observations.dnsCaaError?.code).toBe("DNS_RESOLUTION_FAILED");
  });

  it("skips the CAA lookup entirely for a bare IP literal target - never calls resolveCaa", async () => {
    const resolveCaaSpy = vi.spyOn(dns.promises, "resolveCaa");

    // A blocked (TEST-NET) IP literal, so the HTTP side fails fast and
    // offline too - only `dnsCaa`/`resolveCaa` behavior is under test here.
    const target = normalizeTarget("https://198.51.100.7/");
    const observations = await collectObservations(target, DEFAULT_LIMITS);

    expect(resolveCaaSpy).not.toHaveBeenCalled();
    expect(observations.dnsCaa).toBeUndefined();
    expect(observations.dnsCaaError).toBeUndefined();
  });
});
