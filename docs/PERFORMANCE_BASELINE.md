# Performance Baseline (V1.1)

This is an order-of-magnitude sanity check, not a benchmark suite and not a
guarantee. It exists to answer one question during hardening: did any of the
V1.1 changes (the extra `AbortSignal` plumbing, the injectable clock, the
atomic-write wrapper, the additional redaction lookups) accidentally turn an
O(1)/O(n) operation into something quadratic or otherwise pathological. It
did not - the scanner's own per-check overhead is milliseconds, several
orders of magnitude below the network I/O (DNS + TCP + TLS handshake +
HTTP round-trip) that dominates a real scan against a real remote host.

## Methodology

A one-off script (`packages/scanner-core/test/_perf-scratch.ts`, not part of
the test suite - see the file's own header comment for why a timing
assertion doesn't belong in a suite whose whole point is determinism) runs
`collectObservations` + `runRuleset` (the same acquisition-and-evaluation
path `scan()` uses) 10 times against local loopback fixture servers, and
reports min/median/max wall-clock time. Loopback-only is deliberate: it
isolates the scanner's *own* processing overhead from real-world network
variance, which no amount of internal optimization can affect anyway.

Run with: `pnpm exec tsx packages/scanner-core/test/_perf-scratch.ts`

## Results (this sandbox, one run, 10 iterations each)

| Scenario | min | median | max |
|---|---|---|---|
| Plain HTTP scan (8 rules, no TLS) | 1.2ms | 1.7ms | 12.8ms |
| HTTPS scan (8 rules + TLS certificate inspection) | 5.5ms | 5.9ms | 11.0ms |
| HTTP scan with a single redirect hop | 1.3ms | 1.6ms | 3.0ms |

The TLS scenario costs roughly 3-4ms more than plain HTTP, consistent with
it performing a second, separate TLS handshake purely for certificate
inspection (`tls/inspect.ts`) on top of the main HTTPS request - this is
expected, documented overhead, not a regression.

## What this does NOT measure

- **Real-world scan latency.** A scan against an actual internet host is
  dominated by DNS resolution time and network round-trip time to that
  host, typically tens to hundreds of milliseconds - the scanner's own
  processing (a few milliseconds) is noise by comparison.
- **Memory usage under load.** Not measured; the concurrency tests
  (`concurrency.test.ts`) already establish that 30 simultaneous scans
  don't cross-contaminate state, which is the safety property that
  actually matters for this tool's use case (a CLI run once per invocation,
  not a long-running service).
- **CPU-bound scaling claims.** This is a one-shot measurement in one
  sandboxed environment on one occasion. It is not re-run in CI (timing
  assertions in CI are exactly the kind of non-deterministic test this
  hardening pass avoids elsewhere - see `docs/HARDENING_REVIEW.md`), so
  treat the numbers above as "this order of magnitude," not as a
  regression gate.
