> **English**
>
> OWASP Web Auditor is a passive, deterministic and testable web security posture scanner. It inspects an authorized HTTP(S) origin, its redirect chain, response headers and TLS certificate. The V1.4.1 project baseline documents 19 security rules and a reproducible score. It is a scanner engine and CLI, not a SaaS platform.
>
> **Español**
>
> OWASP Web Auditor es un analizador pasivo, determinista y verificable de la configuración de seguridad web. Inspecciona un origen HTTP(S) autorizado, su cadena de redirecciones, las cabeceras de respuesta y el certificado TLS. La línea base V1.4.1 documenta 19 reglas de seguridad y una puntuación reproducible. Es un motor de análisis y una CLI, no una plataforma SaaS.
>
> **Use only on systems you own or are authorized to assess. / Utilízalo únicamente en sistemas propios o para los que tengas autorización.**
>
> ---
>
# OWASP Web Auditor

A passive, deterministic, testable **Web Security Posture Scanner**. It
performs a read-only inspection of an authorized origin's root HTTP(S)
response, redirect chain, response headers, TLS certificate and DNS CAA
posture. The documented V1.4.1 ruleset contains 19 checks and produces a
reproducible 0-100 score with explicit coverage.

This is Scanner V1: an engine and CLI, not a SaaS. It has no users,
multi-tenancy, billing, dashboard, queues or workers. The roadmap for later
versions is documented in [docs/BACKLOG.md](docs/BACKLOG.md). See
[docs/SCANNER.md](docs/SCANNER.md) and
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for the design and safety
constraints.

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

- `--url` (required): target to scan. A bare hostname (`example.com`) is
  treated as `https://example.com`.
- `--format`: `human` (default) or `json`. In JSON mode, stdout carries
  only the JSON document; diagnostics go to stderr.
- `--output <file>`: write the report to a file instead of stdout.
- `--timeout <ms>`: override the total per-request timeout.

Exit codes: `0` completed / no threshold-triggering finding, `1` completed
with a HIGH or CRITICAL finding, `2` invalid input, `3` scanner/network
failure (including a safety-policy block; see the security model).

## Library API

```ts
import { scan } from "@owasp-web-auditor/scanner-core";

const result = await scan({ url: "https://example.com" });
console.log(result.score.value, result.findings);
```

`scan()` has no framework dependency and can be embedded in a CLI, API
backend or worker. An API and web interface are not part of the current V1
implementation.

## Workspace layout

```text
packages/
  contracts/       shared target, observation, finding and result contracts
  scanner-core/    target validation, safe HTTP client, TLS/DNS acquisition, runner
  security-rules/  19 registered V1.4.1 security rules
  scoring/         deterministic scoring and coverage
apps/
  cli/             `pnpm scan`
docs/
  SCANNER.md
  SECURITY_MODEL.md
  CURRENT_STATE.md
  BACKLOG.md
  FINAL_AUDIT.md
```

## Project status

The repository's current-state document records V1.4.1 (DNS-CAA-001),
19 registered rules and a historical gate result of 492 passing tests.
That test count is a recorded result from the V1.4.1 certification, not a
claim that the suite has been re-run by every subsequent documentation
change. The current audit and CI baseline are tracked in
[docs/FINAL_AUDIT.md](docs/FINAL_AUDIT.md). GitHub Actions validation is
being introduced; check the workflow status on the relevant pull request
before treating the current branch as certified.

## License

MIT - see [LICENSE](LICENSE).
