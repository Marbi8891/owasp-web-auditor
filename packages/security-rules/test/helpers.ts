import type { HttpObservation, ScanObservations, ScanTarget } from "@owasp-web-auditor/contracts";

export function makeTarget(overrides: Partial<ScanTarget> = {}): ScanTarget {
  return {
    input: "https://example.com",
    origin: "https://example.com",
    protocol: "https:",
    hostname: "example.com",
    port: 443,
    ...overrides
  };
}

export function makeHttpObservation(overrides: Partial<HttpObservation> = {}): HttpObservation {
  return {
    requestedUrl: "https://example.com/",
    finalUrl: "https://example.com/",
    statusCode: 200,
    headers: {},
    cookies: [],
    redirects: [],
    finalProtocol: "https:",
    ...overrides
  };
}

export function makeObservations(overrides: Partial<ScanObservations> = {}): ScanObservations {
  return {
    http: makeHttpObservation(),
    ...overrides
  };
}
