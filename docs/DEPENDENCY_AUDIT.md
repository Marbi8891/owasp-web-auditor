# Dependency & Supply-Chain Audit (V1.1)

Scope: every direct dependency declared in any `package.json` in this
monorepo (root, `packages/*`, `apps/cli`), plus a classification of
`pnpm audit`'s output. This document is descriptive, not aspirational - it
reflects what is actually in `pnpm-lock.yaml` as of this hardening pass, not
a target state.

## Runtime (production) dependencies

**None.** Every `dependencies` entry in every package in this workspace is a
`workspace:*` reference to another package in this same monorepo
(`@owasp-web-auditor/contracts`, `@owasp-web-auditor/scanner-core`,
`@owasp-web-auditor/security-rules`, `@owasp-web-auditor/scoring`). There is
no external, third-party runtime dependency anywhere in the shipped CLI or
the scanner-core library. Everything the scanner does at scan time - DNS
resolution, TCP/TLS connections, HTTP parsing, JSON/text formatting - uses
only the Node.js standard library (`node:dns`, `node:net`, `node:tls`,
`node:http`, `node:https`, `node:crypto`, `node:fs`, `node:url`).

This is a deliberate, load-bearing property, not an accident: a security
scanner that itself depends on a large third-party runtime dependency tree
inherits that tree's supply-chain risk (a compromised transitive package
could exfiltrate the very target URLs/credentials the scanner is asked to
probe). Keeping the runtime surface to "Node.js stdlib only" was true of V1
and is preserved unchanged through V1.1's hardening work - none of the
hardening changes in this pass added a runtime dependency.

## Development-only dependencies

All entries below are `devDependencies` at the workspace root, used only for
building, type-checking, linting, and testing. None of them are present in
`dist/` output or reachable when the built CLI runs.

| Package | Why required | Used where | Could Node stdlib do it instead? |
|---|---|---|---|
| `typescript` | The entire codebase is TypeScript; `tsc` is the compiler used by every package's `build`/`typecheck` script. | `pnpm run build`, `pnpm run typecheck` in every package. | No - TypeScript is not part of the Node.js runtime. |
| `vitest` | Test runner for all 39 test files across the workspace (`*.test.ts`). Chosen over `node:test` for its watch mode, `fc`-friendly async assertion API, and workspace-aware config already in place from V1. | `pnpm test`, every `*.test.ts` file. | Partially - Node's built-in `node:test` + `node:assert` could replace it, but this would mean rewriting all 39 existing test files; out of scope for a hardening pass whose explicit mandate is "don't rebuild." |
| `@types/node` | Type definitions for the Node.js APIs used throughout (`node:net`, `node:tls`, `node:dns`, `node:http`, etc.) - required for `tsc` to type-check stdlib calls under `strict` mode. | Every package (transitively, via `tsconfig.base.json`'s `strict`/`noUncheckedIndexedAccess` settings). | No - type declarations aren't runtime code and aren't bundled into `dist/`. |
| `eslint` + `@typescript-eslint/eslint-plugin` + `@typescript-eslint/parser` | Static analysis (unused vars, floating promises, etc.) enforced via `pnpm run lint`. | Root `eslint . --ext .ts` script. | No direct stdlib equivalent for linting. |
| `tsx` | Runs TypeScript directly (via esbuild) for the `pnpm run scan` convenience script and for spawning the CLI as a real subprocess in `apps/cli/test/e2e-stdio.test.ts` (proving the actual stdout/stderr contract, not just the formatting functions in isolation). | `apps/cli/test/e2e-stdio.test.ts`, root `scan` script. | No - Node cannot execute `.ts` files directly without a transpilation step. |
| `fast-check` | Property-based/fuzz testing (added in this hardening pass, spec #39/#40), used narrowly for three areas judged to genuinely benefit from generated-input coverage: IP classification (`scanner-core/test/property-ip-classify.test.ts`), score bounds (`scoring/test/property-score.test.ts`), fingerprint determinism (`security-rules/test/property-fingerprint.test.ts`), and the URL/header-value fuzz tests (`fuzz-target-normalize.test.ts`, `fuzz-header-parsers.test.ts`). | Five test files, listed above. | No practical stdlib equivalent for a shrinking property-test engine; a hand-rolled loop of `Math.random()` calls would lack minimal counterexample shrinking, which is the actual value fast-check adds. |

**Deliberately not added**, per this hardening pass's own findings: no HTTP
client library (the stdlib's `node:http`/`node:https` combined with the
existing pinned-socket/redirect-revalidation logic in `http/request.ts` is
already what SSRF-safety depends on - swapping to `axios`/`got`/`undici`
would mean re-deriving that safety logic against a new library's connection
model for no behavioral gain), no schema-validation library (the
`@owasp-web-auditor/contracts` package's hand-written TypeScript types are
compile-time only by design - this is a CLI tool consuming its own
internally-produced data, not a service parsing untrusted JSON payloads),
and no logging framework (the CLI's `console.error`/stderr-only diagnostic
output, redaction-audited in Task K-M, doesn't need structured logging).

## `pnpm audit` classification

Running `pnpm audit` against the current lockfile reports 5 advisories, all
of them moderate/high/critical severity, and all of them **inside the
`vitest` -> `vite` -> `esbuild` devDependency chain**:

| Advisory | Package | Severity | Reachable in shipped code? |
|---|---|---|---|
| GHSA-67mh-4wv8-2f99 | `esbuild` (bundled by `vite`) | Moderate | **No** - CORS misconfiguration in esbuild's *dev server*, which this project never starts (no `vite dev`, no `vite build` of a web app; `vitest` uses esbuild only as an in-process TypeScript transformer for running tests, never as an HTTP server). |
| Path traversal in Vite's optimized-deps `.map` handling | `vite` | Moderate | **No** - requires Vite's dev server to be running and serving requests; this project never runs `vite`/`vite dev` outside of `vitest`'s internal test-transform usage. |
| `launch-editor` NTLMv2 hash disclosure (Windows) | `vite` | Moderate | **No** - triggered only by Vite's dev-server "open file in editor" feature, never invoked here. |
| `server.fs.deny` bypass on Windows alternate paths | `vite` | High | **No** - same dev-server-only code path. |
| Vitest UI arbitrary file read/execute | `vitest` | Critical | **No** - requires running `vitest --ui`, which this project's `test` script never does (`vitest run`, non-interactive, no UI server). |

**Classification: all 5 are DEV ONLY / NOT REACHABLE.** None of them affect
`packages/*/dist/` or `apps/cli/dist/index.js` - the actual artifacts a user
runs. They affect only the *developer's own machine* while running
`pnpm test` in watch/UI mode or `vite dev`, neither of which this project's
scripts invoke by default.

**Why not upgraded in this pass:** the fix requires `vitest` 3.x/4.x (a
major version bump; 2.1.9 is already the newest 2.x release). A major
version bump to the test runner is a meaningfully different risk than a
patch bump - it can change test semantics, mocking behavior, and
config shape across 300+ existing test assertions, which runs directly
against this hardening pass's own mandate to make targeted, well-understood
changes rather than open a new surface for regressions. This is tracked in
`docs/BACKLOG.md` as a deliberate, explicit deferral (P2: dev-tooling
only, not a product security issue) rather than being silently ignored.

## Node.js version pinning

- Root `package.json` already declared `"engines": { "node": ">=20" }`
  (this predates this hardening pass).
- Added in this pass: a top-level `.nvmrc` file pinning `20`, so
  `nvm use` picks the same floor the `engines` field documents, without
  forcing every contributor onto one exact patch version.
- `packageManager: "pnpm@10.28.0"` was also already pinned at the root,
  which `corepack` honors automatically.

## Package `exports` field verification

Every publishable-shaped package (`contracts`, `scanner-core`,
`security-rules`, `scoring`) declares exactly one export:

```json
"exports": { ".": { "types": "./dist/index.d.ts", "default": "./dist/index.js" } }
```

No package exposes a wildcard (`"./*"`) or any deep subpath. This was
verified empirically, not just by reading the config, in
`apps/cli/test/external-consumer.test.ts`: a genuinely separate `node`
process (not vitest's own module resolver) importing
`@owasp-web-auditor/scanner-core` by bare specifier gets exactly the
intended public API from the compiled `dist/index.js`, while attempting to
deep-import an internal module - either
`@owasp-web-auditor/scanner-core/dist/http/request.js` or the raw
`.../src/http/request.ts` - is rejected by Node's own package-exports
encapsulation with `ERR_PACKAGE_PATH_NOT_EXPORTED`. This matters because
scanner-core's internal modules (raw request handling, TLS inspection
internals) are exactly the surface most likely to change shape between
patch releases; without `exports` enforcement, a consumer depending on
them would break silently and blame the wrong release.

These packages are all `"private": true` and are not published to any
registry - the `exports` field is enforced today purely for the benefit of
`apps/cli` (the only real external consumer that exists), but is verified
as if it were public API, since that is the standard this hardening pass
holds itself to.
