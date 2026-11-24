> **English**
>
> OWASP Web Auditor is a passive, deterministic and testable web security posture scanner. It inspects an authorized HTTP(S) origin, its redirect chain, response headers and TLS certificate, then reports findings from eight OWASP-aligned checks with a reproducible score. Version 1 is a scanner engine and CLI, not a SaaS platform.
>
> **Español**
>
> OWASP Web Auditor es un analizador pasivo, determinista y verificable de la configuración de seguridad web. Inspecciona un origen HTTP(S) autorizado, su cadena de redirecciones, cabeceras de respuesta y certificado TLS. Genera resultados a partir de ocho comprobaciones alineadas con OWASP y una puntuación reproducible. La versión 1 es un motor de análisis y una CLI, no una plataforma SaaS.
>
> **Use only on systems you own or are authorized to assess. / Utilízalo únicamente en sistemas propios o para los que tengas autorización.**
>
> ---
>
# OWASP Web Auditor

A passive, deterministic, testable **Web Security Posture Scanner**. It
performs a safe, read-only inspection of a single origin's root HTTP(S)
response, redirect chain, response headers and TLS certificate, and reports
findings from exactly eight OWASP-aligned checks with a transparent,
reproducible 0-100 score.

This is Scanner V1 (the engine). It is intentionally **not** a SaaS: no
users, no multi-tenancy, no billing, no dashboard, no queues, no workers. See
[docs/SCANNER.md](docs/SCANNER.md) and
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for the full design.

## Quickstart

```bash
pnpm install
pnpm test
pnpm build

pnpm scan --url https://your-authorized-target.example
pnpm scan --url https://your-authorized-target.example --format json
```

Only scan targets you are authorized to test.

## CLI

```text
pnpm scan --url <url> [--format human|json] [--output <file>] [--timeout <ms>]
```

- `--url` (required) - the target to scan. A bare hostname (`example.com`)
  is treated the same as `https://example.com`.
- `--format` - `human` (default) or `json`. In JSON mode, stdout carries
  *only* the JSON document; all logs go to stderr.
- `--output <file>` - write the report to a file instead of stdout.
- `--timeout <ms>` - overrides the total per-request timeout.

Exit codes: `0` completed / no threshold-triggering finding, `1` completed
with a HIGH or CRITICAL finding, `2` invalid input, `3` scanner/network
failure (including a safety-policy block - see the security model doc).

## Library API

```ts
import { scan } from "@owasp-web-auditor/scanner-core";

const result = await scan({ url: "https://example.com" });
console.log(result.score.value, result.findings);
```

`scan()` has no framework dependency (no NestJS, no queue, no database) and
can be embedded in a CLI, an API backend, or a worker.

## Workspace layout

```text
packages/
  contracts/       shared types: ScanTarget, Observation, Finding, ScanResult, SecurityRule
  scanner-core/     target validation, safe HTTP client, TLS inspection, runner
  security-rules/   the 8 V1 checks
  scoring/          deterministic scoring + coverage
apps/
  cli/              `pnpm scan`
docs/
  SCANNER.md
  SECURITY_MODEL.md
```

## Status

Repository audit (spec STEP 0): this repository did not previously exist -
everything above was built new, following the architecture in
`docs/SCANNER.md`. There was no prior implementation to classify as
KEEP/EXTEND/REFACTOR/REPLACE.

## License

MIT - see [LICENSE](LICENSE).
