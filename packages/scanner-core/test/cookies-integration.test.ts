import { afterEach, describe, expect, it } from "vitest";
import { collectObservations } from "../src/observations/collect.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { normalizeTarget } from "../src/target/normalize.js";
import { runRuleset } from "../src/runner/scan.js";
import { startHttpsServer, type FixtureServer } from "./fixtures/server.js";

/**
 * Real-socket, end-to-end proof (not a unit test against a hand-built
 * observation) that cookie structure is captured while the cookie VALUE is
 * never retained anywhere - not in HttpObservation.headers (still fully
 * redacted, same as before this feature existed), not in the
 * CookieObservation itself, and not in any Finding's evidence.
 */
describe("cookie structure vs. secret redaction, end-to-end (spec V1.2.1)", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("captures cookie structure (name + attributes) while Set-Cookie is still fully absent from headers", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, {
        "set-cookie": [
          "session=super-secret-token-value; Secure; HttpOnly; SameSite=Lax",
          "prefs=dark-mode; Path=/"
        ]
      });
      res.end("ok");
    });
    servers.push(server);

    const target = normalizeTarget(server.origin);
    const observations = await collectObservations(target, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort])
    });

    // The raw header is gone entirely - not masked, not present at all.
    expect(observations.http?.headers["set-cookie"]).toBeUndefined();

    // But the structural facts survive, and the SECRET VALUE does not -
    // nowhere in the observation does "super-secret-token-value" appear.
    const serialized = JSON.stringify(observations);
    expect(serialized).not.toContain("super-secret-token-value");
    expect(serialized).not.toContain("dark-mode");

    expect(observations.http?.cookies).toEqual([
      { name: "session", secure: true, httpOnly: true, sameSite: "Lax", hasHostPrefix: false, hasSecurePrefix: false },
      { name: "prefs", secure: false, httpOnly: false, path: "/", hasHostPrefix: false, hasSecurePrefix: false }
    ]);
  });

  it("a full scan flags the insecure 'prefs' cookie but not the well-configured 'session' cookie, and no finding leaks the cookie value", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, {
        "set-cookie": [
          "session=super-secret-token-value; Secure; HttpOnly; SameSite=Lax",
          "prefs=dark-mode"
        ],
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "strict-transport-security": "max-age=31536000",
        "permissions-policy": "geolocation=()"
      });
      res.end("ok");
    });
    servers.push(server);

    const target = normalizeTarget(server.origin);
    const observations = await collectObservations(target, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort])
    });
    const { findings } = runRuleset(target, observations);

    const cookieFindings = findings.filter((f) => f.ruleId === "WEB-COOKIES-001");
    expect(cookieFindings.every((f) => !f.title.includes('"session"'))).toBe(true);
    expect(cookieFindings.some((f) => f.title.includes('"prefs"'))).toBe(true);

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("super-secret-token-value");
    expect(serialized).not.toContain("dark-mode");
  });

  it("a response with no Set-Cookie header at all produces zero WEB-COOKIES-001 findings, not a FAILED status", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, {});
      res.end("ok");
    });
    servers.push(server);

    const target = normalizeTarget(server.origin);
    const observations = await collectObservations(target, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort])
    });
    const { evaluations, findings } = runRuleset(target, observations);

    expect(evaluations.find((e) => e.ruleId === "WEB-COOKIES-001")?.status).toBe("EVALUATED");
    expect(findings.filter((f) => f.ruleId === "WEB-COOKIES-001")).toEqual([]);
  });
});
