/* eslint-disable no-console */
// One-off performance baseline measurement (spec #R-T). NOT a test file
// (doesn't match *.test.ts, vitest never collects it) and NOT meant to be
// committed as permanent CI infrastructure - timing assertions in a test
// suite are exactly the kind of non-determinism this hardening pass spends
// its effort eliminating elsewhere. Run manually with:
//   pnpm exec tsx packages/scanner-core/test/_perf-scratch.ts
// and paste the results into docs/PERFORMANCE_BASELINE.md.
import { collectObservations } from "../src/observations/collect.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { normalizeTarget } from "../src/target/normalize.js";
import { runRuleset } from "../src/runner/scan.js";
import {
  getSelfSignedCert,
  startHttpServer,
  startHttpsServer
} from "./fixtures/server.js";

async function fullScan(origin: string, allowedTestOrigins: Set<string>): Promise<void> {
  const target = normalizeTarget(origin);
  const observations = await collectObservations(target, DEFAULT_LIMITS, { allowedTestOrigins });
  runRuleset(target, observations);
}

async function timeIt(label: string, fn: () => Promise<void>, iterations: number): Promise<void> {
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const start = process.hrtime.bigint();
    await fn();
    const end = process.hrtime.bigint();
    samples.push(Number(end - start) / 1_000_000);
  }
  samples.sort((a, b) => a - b);
  const min = samples[0];
  const median = samples[Math.floor(samples.length / 2)];
  const max = samples[samples.length - 1];
  console.log(`${label}: min=${min?.toFixed(1)}ms median=${median?.toFixed(1)}ms max=${max?.toFixed(1)}ms (n=${iterations})`);
}

async function main(): Promise<void> {
  const plain = await startHttpServer((_req, res) => {
    res.writeHead(200, {
      "content-security-policy": "default-src 'self'",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "strict-origin-when-cross-origin",
      "permissions-policy": "geolocation=()"
    });
    res.end("ok");
  });

  const cert = getSelfSignedCert();
  const https_ = await startHttpsServer(
    (_req, res) => {
      res.writeHead(200, {
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "strict-transport-security": "max-age=31536000",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=()"
      });
      res.end("ok");
    },
    { certBundle: cert }
  );

  let redirectHops = 0;
  const redirectTarget = await startHttpServer((_req, res) => {
    res.writeHead(200, { "content-security-policy": "default-src 'self'" });
    res.end("ok");
  });
  const redirectChain = await startHttpServer((_req, res) => {
    redirectHops++;
    res.writeHead(302, { location: redirectTarget.origin });
    res.end();
  });

  try {
    await timeIt(
      "Plain HTTP scan (8 rules, no TLS)",
      async () => {
        await fullScan(plain.origin, new Set([plain.hostPort]));
      },
      10
    );

    await timeIt(
      "HTTPS scan (8 rules + TLS certificate inspection)",
      async () => {
        await fullScan(https_.origin, new Set([https_.hostPort]));
      },
      10
    );

    await timeIt(
      "HTTP scan with a single redirect hop",
      async () => {
        await fullScan(redirectChain.origin, new Set([redirectChain.hostPort, redirectTarget.hostPort]));
      },
      10
    );

    console.log(`(redirect target was hit ${redirectHops} times, sanity check)`);
  } finally {
    await Promise.all([plain.close(), https_.close(), redirectTarget.close(), redirectChain.close()]);
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
