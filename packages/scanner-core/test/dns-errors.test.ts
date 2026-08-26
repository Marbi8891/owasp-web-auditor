import dns from "node:dns";
import { afterEach, describe, expect, it, vi } from "vitest";
import { resolveSafely } from "../src/target/resolve.js";
import { NetworkAcquisitionError } from "../src/errors.js";

/**
 * Conservative-failure DNS scenarios (spec #7): whatever goes wrong, the
 * result must be a clean NetworkAcquisitionError - never a connection
 * attempt, never an uncaught exception, never a hang.
 */
describe("DNS failure modes fail closed", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("NXDOMAIN surfaces as NetworkAcquisitionError", async () => {
    const err = Object.assign(new Error("queryA ENOTFOUND nxdomain.invalid"), { code: "ENOTFOUND" });
    vi.spyOn(dns.promises, "lookup").mockRejectedValueOnce(err);
    await expect(resolveSafely("nxdomain.invalid", 2000)).rejects.toThrow(NetworkAcquisitionError);
  });

  it("SERVFAIL surfaces as NetworkAcquisitionError", async () => {
    const err = Object.assign(new Error("queryA ESERVFAIL"), { code: "ESERVFAIL" });
    vi.spyOn(dns.promises, "lookup").mockRejectedValueOnce(err);
    await expect(resolveSafely("servfail.invalid", 2000)).rejects.toThrow(NetworkAcquisitionError);
  });

  it("an empty answer set surfaces as NetworkAcquisitionError, not a silent pass", async () => {
    vi.spyOn(dns.promises, "lookup").mockResolvedValueOnce([]);
    await expect(resolveSafely("empty-answer.invalid", 2000)).rejects.toThrow(NetworkAcquisitionError);
  });

  it("a DNS resolution that never returns is bounded by dnsTimeoutMs, not left hanging", async () => {
    vi.spyOn(dns.promises, "lookup").mockImplementationOnce(() => new Promise(() => {})); // never settles
    await expect(resolveSafely("never-resolves.invalid", 100)).rejects.toThrow(NetworkAcquisitionError);
  }, 5_000);

  it("a rejected lookup never leaves resolveSafely resolved with a fabricated address", async () => {
    vi.spyOn(dns.promises, "lookup").mockRejectedValueOnce(new Error("getaddrinfo failed"));
    await expect(resolveSafely("broken.invalid", 2000)).rejects.toBeInstanceOf(NetworkAcquisitionError);
  });
});
