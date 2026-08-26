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
        // base-uri/object-src/form-action added alongside WEB-CSP-002/
        // WEB-CSP-003 (V1.2.6) - without these, this fixture would no
        // longer be "well-configured" and would legitimately produce 2 new
        // LOW findings (missing base-uri, missing form-action; object-src
        // is still covered by the default-src fallback). Documented,
        // deliberate fixture update - see CHANGELOG.md's V1.2.6 entry.
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'",
        "permissions-policy": "geolocation=()",
        // Added alongside WEB-CORP-001/WEB-COOP-001/WEB-COEP-001 (V1.2.2-4) -
        // without these, this fixture would no longer be "well-configured"
        // and would legitimately produce 3 new INFO findings. This is a
        // deliberate, documented, tested fixture update, not a regression:
        // see CHANGELOG.md's V1.2.2-V1.2.4 entries.
        "cross-origin-resource-policy": "same-origin",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp"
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

    // Missing CSP + insufficient frame protection (no CSP frame-ancestors, no XFO),
    // plus the 3 INFO-level cross-origin-isolation headers this fixture also
    // doesn't set (WEB-CORP-001/WEB-COOP-001/WEB-COEP-001, added V1.2.2-4).
    // The fixture's self-signed cert also triggers TLS-CERT-001 independently.
    const headerFindingIds = findings.filter((f) => f.category === "HEADERS").map((f) => f.ruleId).sort();
    expect(headerFindingIds).toEqual([
      "WEB-COEP-001",
      "WEB-COOP-001",
      "WEB-CORP-001",
      "WEB-CSP-001",
      "WEB-FRAME-001"
    ]);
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
