# Dependency and supply-chain audit

**Audit date:** 2026-12-02  
**Repository baseline:** V1.4.1 source tree  
**Status:** Inventory refreshed from package manifests; vulnerability and license checks NOT RUN in this environment.

## Scope and evidence

This inventory is based on the root and workspace `package.json` files visible on the audit branch. It does not claim that `pnpm audit`, an SBOM generator, or a license scanner has been executed. The GitHub Actions workflow added in this branch runs `pnpm audit --prod --audit-level=moderate`; its result is pending.

## Production dependencies

The previous V1.1 statement that the scanner has no third-party runtime dependencies is no longer accurate.

| Package | Declared range | Declared by | Role |
|---|---|---|---|
| `psl` | `^1.15.0` | `packages/scanner-core/package.json` | Public Suffix List lookup used by DNS CAA parent-domain processing. |

Workspace packages also depend on one another through `workspace:*` references. The `psl` package is a production dependency and must be included in the shipped scanner-core dependency and supply-chain review.

No claim is made here about the exact resolved version, current advisories, transitive production dependency graph, or license compliance. Those require inspection of the current lockfile and execution of the corresponding tooling.

## Development dependencies

The root manifest declares:

| Package | Declared range | Purpose |
|---|---|---|
| `@types/node` | `^22.10.5` | Node.js type declarations |
| `@typescript-eslint/eslint-plugin` | `^8.19.1` | TypeScript ESLint rules |
| `@typescript-eslint/parser` | `^8.19.1` | TypeScript parser for ESLint |
| `eslint` | `^8.57.1` | Static linting |
| `fast-check` | `^4.9.0` | Property-based and fuzz-style tests |
| `tsx` | `^4.19.2` | TypeScript execution for CLI/test workflows |
| `typescript` | `^5.7.3` | Type checking and compilation |
| `vitest` | `^2.1.8` | Unit and integration test runner |

The workspace packages also declare TypeScript in their development dependencies. The exact resolved versions are controlled by `pnpm-lock.yaml`.

## Historical advisory data

The earlier V1.1 report listed five advisories in the Vitest/Vite/esbuild development toolchain and classified them as development-only. That is a historical result, not a current finding. It must not be used as evidence of the current advisory state.

Required refresh:

1. Run `pnpm audit` against the current lockfile.
2. Run `pnpm audit --prod` separately to isolate production dependencies.
3. Identify the exact affected package versions and dependency paths.
4. Assess exploit preconditions and whether vulnerable code is reachable in the scanner's actual runtime.
5. Record severity, affected version range, patched version and mitigation.
6. Do not mark an advisory unreachable solely because its package is labelled a development dependency; document the actual execution context.

## Supply-chain controls and gaps

Observed controls:

- `pnpm-lock.yaml` is committed.
- Root `packageManager` pins pnpm 10.28.0.
- Root `engines` requires Node.js >=20.
- `.nvmrc` pins Node 20.
- Workspace packages expose a single package-root export rather than wildcard deep imports.

Not yet evidenced as completed:

- Automated SBOM generation and retention.
- License allowlist/denylist verification.
- Automated static application security testing.
- Dependency review for pull requests.
- A current, reproducible full and production dependency audit result.
- Coverage reporting and an explicit coverage threshold.

## Current disposition

- Production dependency inventory: **UPDATED** (`psl` identified).
- Development dependency inventory: **UPDATED** from manifests.
- Vulnerability audit: **PENDING execution**.
- License audit: **PENDING execution**.
- SBOM: **PENDING implementation**.
- CI dependency audit: **ADDED, NOT YET VERIFIED**.

Do not describe the dependency surface as zero-runtime-dependency until the `psl` dependency is removed or the statement is otherwise corrected. Do not describe the current dependency set as vulnerability-free until the new CI audit has completed successfully.
