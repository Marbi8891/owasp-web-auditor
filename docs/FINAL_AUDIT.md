# Final technical audit — 2026-12-02

## Executive result

**Audit status: PARTIAL — repository inspected; runtime gates not executable from the connected GitHub interface.**

Repository: `Marbi8891/owasp-web-auditor`  
Default branch at audit start: `main`  
Main HEAD at audit start: `78e4814d80753aad51e86eab4614cb50dc3127dd`  
Last main commit observed: 2026-11-24, `docs: improve bilingual project presentation`  
Repository visibility: public  
Connected GitHub permissions: admin, maintain, push, pull  
Working branch created: `docs/final-audit-and-ci-baseline`

The repository is a TypeScript/pnpm monorepo with the four expected packages and CLI. The current documented product state is V1.4.1 with 19 rules and a historical claim of 492 passing tests. That test count is **not re-certified by this audit**: the available GitHub integration can inspect and write repository content, branches and PRs, but does not provide a shell to run pnpm commands. A CI workflow has been added on this branch so GitHub Actions can execute the gates after the PR is opened.

No changes were made to `main`, no release was published, and no active scan was run.

## Repository inventory and architecture

Observed root files include `README.md`, `CHANGELOG.md`, `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `tsconfig.base.json`, `vitest.config.ts`, and `.eslintrc.cjs`.

Observed workspace:

- `packages/contracts`: shared target, observation, finding, evaluation, result, score and rule contracts.
- `packages/scanner-core`: target normalization/resolution, pinned HTTP transport, redirect handling, TLS and DNS CAA acquisition, scan runner.
- `packages/security-rules`: 19 registered rules, including DNS-CAA-001.
- `packages/scoring`: deterministic scoring and coverage.
- `apps/cli`: CLI argument parsing and human/JSON output.
- `docs/`: scanner/security documentation, backlog, current state, release notes and audits.

This is not yet a modular V2 architecture: acquisition and evaluation are still organized around the V1 scanner pipeline and a single global ruleset. Remediation, baseline comparison, email, HTML, CT discovery and module selection are not present in the inspected tree.

## Findings

### F-01 — README describes a superseded ruleset and audit state
**Severity: MEDIUM | Status: CONFIRMED**

The README still says there are exactly eight checks and describes the repository as a new project with no prior implementation. The current ruleset registry contains 19 rules and `docs/CURRENT_STATE.md` records V1.4.1. The README is materially stale and should be updated against the verified current contracts and CLI.

### F-02 — Dependency audit is stale about production dependencies
**Severity: HIGH | Status: CONFIRMED**

`docs/DEPENDENCY_AUDIT.md` states that there are no external runtime dependencies and that the scanner uses only Node.js standard-library facilities. However, `packages/scanner-core/package.json` declares `psl: ^1.15.0` under `dependencies`, and the DNS CAA implementation relies on the Public Suffix List. The previous classification and advisory analysis therefore cannot be treated as a current dependency audit. Re-run `pnpm audit` against the present lockfile and refresh the inventory, license and reachability analysis. No claim is made here that psl is vulnerable.

### F-03 — No GitHub Actions workflow existed on main
**Severity: HIGH | Status: CONFIRMED**

The recursive main tree contained no `.github/workflows` path and the `.github` contents endpoint returned 404. This matches the P1 backlog item stating CI integration did not exist. A reproducible CI workflow has now been added on the audit branch. It runs frozen-lockfile installation, lint, typecheck, tests, build and a production dependency audit. It remains **UNVERIFIED** until GitHub Actions executes it successfully.

### F-04 — Historical test count is not a current test result
**Severity: HIGH | Status: UNVERIFIED**

`docs/CURRENT_STATE.md` records 492/492 tests at the V1.4.1 gate. The audit has not executed those tests against the current main HEAD. Treat 492 as a historical certification recorded by the project, not as a test result obtained on 2026-12-02. CI must establish the current baseline.

### F-05 — Current-state and security documentation need a synchronized refresh
**Severity: MEDIUM | Status: CONFIRMED**

`docs/CURRENT_STATE.md` is centered on the V1.4.1 transition and contains historical gate results. `docs/HARDENING_REVIEW.md` and `docs/DEPENDENCY_AUDIT.md` identify themselves as V1.1 audits. They are useful historical records but should not be presented as a fresh V2 readiness assessment. The backlog correctly records multiple unimplemented roadmap items.

### F-06 — No evidence of an active PR or development branch at audit start
**Severity: LOW | Status: CONFIRMED**

The GitHub branch listing contained only `main`; the all-state PR query returned no PRs and the open-issues query returned no issues. A dedicated audit branch has since been created. This audit PR is the first proposed change from this pass.

### F-07 — Rule count and version terminology require explicit documentation
**Severity: LOW | Status: CONFIRMED**

The registry contains 19 rules and exports `RULESET_VERSION = 1.4.0`. The current-state document calls the completed subphase V1.4.1 (DNS-CAA-001). The distinction appears intentional: product subphase/release label versus ruleset semantic version. The README and release documentation should explain the separate version axes rather than treating them as contradictory.

## Security review — source inspection

The inspected source supports the documented security design in the following areas:

- `resolveSafely()` resolves all DNS candidates, rejects the whole resolution if any candidate is blocked, and returns a pinned address.
- `pinnedLookup()` forces the HTTP/TLS connection to use the validated address instead of resolving again.
- `fetchWithRedirects()` validates and resolves every redirect hop before connecting, and rejects non-HTTP(S) redirect schemes.
- The HTTP request layer centralizes timeout and response-byte limits; the scanner's observation collector is documented to disable body consumption for the existing passive checks.
- Header redaction removes credential-bearing headers before observations are stored.
- DNS CAA acquisition is implemented as a separate metadata lookup and is not used to select the HTTP connection address.
- Coverage and scan-status guards prevent acquisition-independent NOT_APPLICABLE results from making a fully blocked scan appear partially assessed.

These are source-inspection observations, not a substitute for re-running the security-invariant, adversarial SSRF, DNS-rebinding, redirect, cancellation and resource-exhaustion tests. No fresh penetration test or dynamic security test was performed.

## Backlog classification

| Backlog item / roadmap capability | Audit classification | Evidence / next action |
|---|---|---|
| Vitest/Vite upgrade for historical dev advisories | PENDING | Dedicated major-version upgrade and full regression run; refresh advisory data first. |
| GitHub Actions CI | INCOMPLETE | Workflow added on this branch; await first green run and fix any failures. |
| JSON Schema for CLI output | PENDING | No schema path found in recursive tree. |
| `schemaVersion` on ScanResult | PENDING | Not present in inspected ScanResult contract. |
| Cross-host redirect allowlist scoring | DEFERRED / LATER | Explicitly deferred in backlog; not required for current roadmap gate. |
| CSP style-src analysis | PENDING / LATER | Backlog item; no dedicated rule found. |
| CORS arbitrary-origin reflection probe | BLOCKED BY SCOPE DECISION | Requires an additional request and a reviewed active-probe policy. |
| TLS protocol-version grading | BLOCKED | Existing client minimum-version behavior prevents observing legacy-only protocol negotiation. |
| TLS weak cipher grading | BLOCKED | Existing client cipher offer excludes the weak families the rule would need to observe. |
| Certificate chain depth/completeness | BLOCKED | Requires empirical verification of peer-chain semantics before rule design. |
| DNS CAA policy-content analysis | PENDING | CAA presence exists; issuer-to-CA-domain correlation does not. |
| DNS A/AAAA/CNAME/NS/MX/TXT posture | PENDING | No corresponding acquisition/rules found in tree; each needs a defensible rule-quality proposal. |
| DNSSEC | BLOCKED / INVESTIGATION | Current DNS API does not expose the evidence described in backlog; investigate raw DNS query support first. |
| Email SPF/DMARC/DKIM/MTA-STS/TLS-RPT | PENDING (V1.5) | No email module found. Must require an explicit domain input. |
| HTML mixed-content/SRI/third-party inventory | PENDING (V1.6) | No HTML module found. Requires isolated body-download and decompression budgets. |
| Certificate Transparency and asset inventory | PENDING (V1.7) | No CT module found. Discovery must never trigger scanning automatically. |
| Remediation engine/adapters | PENDING (V1.8) | No remediation package found. Must remain advisory and prove findings/score invariance. |
| Baseline comparison | PENDING (V1.9) | No baseline package or comparison command found. |
| Modular execution / V2 architecture | PENDING (V2.0) | No module-selection contract or isolated module runner found. |
| API / web UI | NOT APPROVED / OUT OF BASELINE | The specification asks to evaluate these; no decision or implementation was found. Keep separate from scanner-core. |
| SBOM, license verification, static analysis and coverage reporting | INCOMPLETE | Not evidenced in the workflow or inspected root scripts; define tooling and acceptance thresholds. |

No backlog item is marked COMPLETED merely because it appears in documentation. “OBSOLETE” is not assigned without evidence that an item has been superseded or withdrawn.

## CI baseline added on this branch

Added `.github/workflows/ci.yml` with:

1. Node.js 20 and pnpm 10.28.0.
2. `pnpm install --frozen-lockfile`.
3. ESLint.
4. TypeScript typecheck.
5. Vitest unit and integration suite.
6. Workspace build.
7. Production dependency audit at moderate severity.

The workflow uses fixture-based tests only; it does not scan external systems. The workflow itself has not yet run in GitHub Actions. SBOM generation, license policy enforcement, coverage thresholds and SAST remain follow-up CI work.

## Limitations of this audit

The connected GitHub interface did not provide a shell/terminal or a local checkout. Therefore this pass did not execute pnpm commands, inspect generated build output, calculate actual coverage, reproduce dependency advisories, inspect every source file line-by-line, or run dynamic tests. The findings above distinguish source observations from historical documentation and unverified claims.

## Recommended sequence

1. Merge no changes until the new CI workflow has completed successfully.
2. Correct README and refresh dependency/data-handling/security documentation against current code.
3. Re-certify the V1.4.1 baseline with CI and capture exact test/build/audit results.
4. Continue V1.4 DNS only after a rule-quality proposal for each record type; do not combine all record types into a single speculative rule.
5. Proceed to V1.5 email posture with explicit domain input and independent DNS resource budgets.
6. Keep V1.6+ work on isolated feature branches, preserving the existing passive web scan path and its security invariants.

## Audit disposition

**Phase 0: source and repository inspection completed to the limits stated above. Runtime certification remains pending.** No production release or merge is authorized by this report.
