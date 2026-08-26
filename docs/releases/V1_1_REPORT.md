# V1.1 Report - Hardening, Adversarial Testing & Reliability

## SCOPE

Harden the existing 8-rule V1 scanner (`scanner-core`, `security-rules`,
`scoring`, `apps/cli`) against false negatives in target safety, false
positives in findings, false success states, uncaught exceptions, hangs,
resource leaks, and non-determinism. Explicitly excluded from scope: any
new check family, a 9th security rule, or any new commercial/SaaS surface
(database, queue, framework, auth, billing).

## BASELINE

- Single pre-existing commit: `29bf42c feat: build web security scanner v1`
  (85 files, 6336 insertions).
- 17 test files, ~92 test cases (counted as `it()`/`it.each()` call sites in
  the baseline commit - `it.each` expands to more assertions at run time,
  so this is a lower bound, not the exact executed count at that commit).
- 8 rules: WEB-HTTPS-001, TLS-CERT-001, WEB-HSTS-001, WEB-CSP-001,
  WEB-NOSNIFF-001, WEB-REFERRER-001, WEB-PERMISSIONS-001, WEB-FRAME-001.
- `pnpm lint`/`typecheck`/`test`/`build` all green at baseline (re-verified
  at the start of this hardening pass, not assumed).

## NEW CAPABILITIES

None in the check-family sense (none were in scope - see SCOPE). Additions
were all either tests, or small-footprint reliability/operability features:
`AbortSignal` cancellation on `scan()`, an injectable clock on TLS
inspection for deterministic expiry testing, atomic `--output` writes,
duplicate-CLI-argument rejection, and an honest zero-coverage CLI display
state.

## FILES CHANGED

12 commits on top of the baseline (`29bf42c..HEAD`), touching 21 source
files and adding 29 new test files plus 8 new/updated documentation files.
Full list: `git log --stat 29bf42c..HEAD`.

## RULES ADDED

None. `PROHIBIDO AÑADIR LA REGLA 9` honored throughout - see
`docs/BACKLOG.md` for ideas that surfaced during this pass and were
deliberately deferred rather than implemented.

## RULES MODIFIED

- `WEB-REFERRER-001` (still v1 - the fingerprint/scope/severity contract is
  unchanged, only the internal weak-value detection logic was corrected;
  see SECURITY BUGS FIXED below for why this isn't a versioned behavior
  change under this project's own contract-versioning rule: it's a bug fix
  restoring intended spec-compliant behavior, not a deliberate policy
  change).

## SECURITY IMPACT

Net positive, no regressions. One genuine resource-leak bug fixed
(`TOTAL_TIMEOUT` socket leak), one genuine false-positive bug fixed
(Referrer-Policy fallback-list semantics), one genuine reliability gap
fixed (CLI duplicate-argument handling), one genuine data-integrity gap
fixed (non-atomic `--output` writes), and one genuine trust/honesty gap
fixed (100/100-with-0%-coverage display). No SSRF, DNS-rebinding, or
redirect-safety regressions found under significantly expanded adversarial
testing - full detail in `docs/HARDENING_REVIEW.md`'s 26-row threat table.

## TESTS BEFORE

~92 test cases (17 files), per BASELINE above.

## TESTS AFTER

333 test cases (37 files), all passing, verified via `pnpm test` on the
final commit.

## REGRESSIONS FOUND

None. Every original V1 test still passes unmodified in its assertions
(some golden-test files gained additional edge cases alongside their
original assertions, but no existing assertion was weakened or removed to
make a new behavior pass).

## REGRESSIONS FIXED

Not applicable (none found) - see the 4 genuine bugs found and fixed
instead, listed under SECURITY IMPACT and detailed in
`docs/HARDENING_REVIEW.md`.

## KNOWN LIMITATIONS

See `docs/SECURITY_MODEL.md` and `docs/SCANNER.md`'s respective "Known
limitations" sections for the authoritative, current list. Headline items:
5 `pnpm audit` advisories remain in the `vitest`/`vite`/`esbuild`
devDependency chain (DEV ONLY / NOT REACHABLE, deliberately deferred - see
`docs/DEPENDENCY_AUDIT.md`); certificate `authorized`/`authorizationError`
fields remain real-clock-dependent (only `daysUntilExpiration` has an
injectable clock).

## PERFORMANCE IMPACT

Negligible and expected: TLS scans cost ~3-4ms more than plain HTTP
(a second handshake for certificate inspection, which already existed
pre-hardening) - see `docs/PERFORMANCE_BASELINE.md`. No hardening change
(AbortSignal plumbing, atomic writes, extra redaction lookups) introduced
measurable overhead; all per-scan processing remains in the low
single-digit milliseconds against loopback fixtures.

## NEXT VERSION

V1.2 - Web/Browser Posture Expansion, starting with V1.2.1 (Cookies) as
its own independently-gated subphase, per the project's own "one small
feature, test everything, then the next" evolution rule. See
`docs/CURRENT_STATE.md` for the audit that confirms V1.1 is certified green
and clears this transition.
