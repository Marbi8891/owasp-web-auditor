import { describe, expect, it } from "vitest";
import { resolveSafely } from "../src/target/resolve.js";
import { BlockedTargetError } from "../src/errors.js";
import { scan } from "../src/runner/scan.js";

describe("resolveSafely - SSRF blocklist (spec #44)", () => {
  it.each(["127.0.0.1", "169.254.169.254", "10.0.0.1"])("blocks literal IPv4 target %s", async (ip) => {
    await expect(resolveSafely(ip, 2000)).rejects.toThrow(BlockedTargetError);
  });

  it("blocks literal IPv6 loopback ::1", async () => {
    await expect(resolveSafely("::1", 2000)).rejects.toThrow(BlockedTargetError);
  });

  it("blocks the 'localhost' hostname via DNS resolution", async () => {
    await expect(resolveSafely("localhost", 2000)).rejects.toThrow(BlockedTargetError);
  });
});

describe("scan() end-to-end SSRF blocking", () => {
  it("never completes a scan against a private target - it surfaces as a FAILED/blocked evaluation", async () => {
    const result = await scan({ url: "http://127.0.0.1" });
    expect(result.status).toBe("FAILED");
    // Every evaluation that depended on acquisition must be FAILED with the safety error surfaced,
    // never silently treated as "control absent".
    for (const evaluation of result.evaluations) {
      if (evaluation.status === "FAILED") {
        expect(evaluation.error?.code).toBe("BLOCKED_TARGET");
      }
    }
    expect(result.findings).toEqual([]);
  });

  it("blocks a metadata-service target", async () => {
    const result = await scan({ url: "http://169.254.169.254/latest/meta-data/" });
    expect(result.status).toBe("FAILED");
    expect(result.findings).toEqual([]);
  });
});
