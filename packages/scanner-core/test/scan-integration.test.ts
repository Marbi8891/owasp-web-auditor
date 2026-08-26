import { afterEach, describe, expect, it } from "vitest";
import { collectObservations } from "../src/observations/collect.js";
import { runRuleset } from "../src/runner/scan.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { normalizeTarget } from "../src/target/normalize.js";
import { startHttpsServer, type FixtureServer } from "./fixtures/server.js";

describe("end-to-end vertical slice: acquisition -> rules -> findings", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("produces zero findings for a well-configured HTTPS response", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "permissions-policy": "geolocation=()"
      });
      res.end("ok");
    });
    servers.push(server);

    const target = normalizeTarget(server.origin);
    const testOptions = { allowedTestOrigins: new Set([server.hostPort]) };
    const observations = await collectObservations(target, DEFAULT_LIMITS, testOptions);
    const { evaluations, findings } = runRuleset(target, observations);

    // All HEADER-based checks pass; the fixture's self-signed cert is the only
    // expected finding (TLS-CERT-001), confirming the rule genuinely inspects
    // the certificate rather than assuming success.
    const headerFindings = findings.filter((f) => f.category === "HEADERS");
    expect(headerFindings).toEqual([]);
    const tlsEval = evaluations.find((e) => e.ruleId === "TLS-CERT-001");
    expect(tlsEval?.status).toBe("EVALUATED");
  });

  it("flags a missing Content-Security-Policy header (WEB-CSP-001)", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, {
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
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

    // Missing CSP + insufficient frame protection (no CSP frame-ancestors, no XFO).
    // The fixture's self-signed cert also triggers TLS-CERT-001 independently.
    const headerFindingIds = findings.filter((f) => f.category === "HEADERS").map((f) => f.ruleId).sort();
    expect(headerFindingIds).toEqual(["WEB-CSP-001", "WEB-FRAME-001"]);
    const csp = findings.find((f) => f.ruleId === "WEB-CSP-001");
    expect(csp).toBeDefined();
    expect(csp?.severity).toBe("MEDIUM");
    expect(csp?.confidence).toBe("HIGH");
    expect(csp?.evidence).toEqual({ header: "content-security-policy", observed: false });
  });

  it("reports a self-signed certificate as not authorized", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { "content-security-policy": "default-src 'self'" });
      res.end("ok");
    });
    servers.push(server);

    const target = normalizeTarget(server.origin);
    const observations = await collectObservations(target, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort])
    });
    const { findings } = runRuleset(target, observations);

    const certFinding = findings.find((f) => f.ruleId === "TLS-CERT-001");
    expect(certFinding).toBeDefined();
    expect(certFinding?.severity).toBe("HIGH");
    expect(certFinding?.evidence.authorized).toBe(false);
  });
});
