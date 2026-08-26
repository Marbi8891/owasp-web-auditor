export type OutputFormat = "human" | "json";

export type CliArgs = {
  url: string;
  format: OutputFormat;
  output?: string;
  timeoutMs?: number;
};

export class CliArgError extends Error {}

/**
 * Deliberately minimal flag surface (spec #38: "no crear 25 flags").
 *   --url <url>            required
 *   --format human|json    optional, default "human"
 *   --output <file>        optional, write report to a file instead of stdout
 *   --timeout <ms>         optional, overrides the total request timeout
 */
export function parseArgs(argv: string[]): CliArgs {
  let url: string | undefined;
  let format: OutputFormat = "human";
  let output: string | undefined;
  let timeoutMs: number | undefined;
  // Tracks which flags have already been seen, so a repeated flag is a
  // clear, explicit error instead of "last one silently wins" - a duplicate
  // is far more likely to be a user mistake (a copy-pasted command line, a
  // shell-script bug appending flags twice) than an intentional override,
  // and silently picking one is exactly the kind of ambiguous-input
  // behavior a security tool should refuse rather than guess at (spec #32).
  const seen = new Set<string>();

  function markSeen(flag: string): void {
    if (seen.has(flag)) {
      throw new CliArgError(`Duplicate argument: "${flag}" was already provided.`);
    }
    seen.add(flag);
  }

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--url":
        markSeen(arg);
        url = argv[++i];
        break;
      case "--format": {
        markSeen(arg);
        const value = argv[++i];
        if (value !== "human" && value !== "json") {
          throw new CliArgError(`--format must be "human" or "json", got "${value ?? ""}".`);
        }
        format = value;
        break;
      }
      case "--output":
        markSeen(arg);
        output = argv[++i];
        break;
      case "--timeout": {
        markSeen(arg);
        const value = Number(argv[++i]);
        if (!Number.isFinite(value) || value <= 0) {
          throw new CliArgError("--timeout must be a positive number of milliseconds.");
        }
        timeoutMs = value;
        break;
      }
      default:
        throw new CliArgError(`Unknown argument: "${arg}".`);
    }
  }

  if (!url) {
    throw new CliArgError("--url is required. Usage: scan --url <url> [--format human|json] [--output <file>] [--timeout <ms>]");
  }

  return { url, format, ...(output !== undefined ? { output } : {}), ...(timeoutMs !== undefined ? { timeoutMs } : {}) };
}
