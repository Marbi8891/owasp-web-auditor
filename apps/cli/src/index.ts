#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { rename, rm, writeFile } from "node:fs/promises";
import type { Finding, ScanResult } from "@owasp-web-auditor/contracts";
import { InvalidTargetError, scan } from "@owasp-web-auditor/scanner-core";
import { CliArgError, parseArgs } from "./args.js";
import { formatHuman } from "./format-human.js";
import { formatJson } from "./format-json.js";

/**
 * Exit code contract (spec #41 - documented, stable, never changed silently):
 *   0  scan completed (COMPLETED or PARTIAL) and no HIGH/CRITICAL finding
 *      with confidence HIGH or MEDIUM was found.
 *   1  scan completed, but at least one such HIGH/CRITICAL finding exists.
 *   2  invalid input (bad CLI arguments, or a target that fails to parse).
 *   3  scanner/network failure - the scan's overall status is FAILED, or
 *      an unexpected internal error occurred.
 */
const EXIT_OK = 0;
const EXIT_THRESHOLD_EXCEEDED = 1;
const EXIT_INVALID_INPUT = 2;
const EXIT_SCANNER_FAILURE = 3;

function exceedsThreshold(findings: Finding[]): boolean {
  return findings.some((f) => (f.severity === "HIGH" || f.severity === "CRITICAL") && f.confidence !== "LOW");
}

function determineExitCode(result: ScanResult): number {
  if (result.status === "FAILED") return EXIT_SCANNER_FAILURE;
  return exceedsThreshold(result.findings) ? EXIT_THRESHOLD_EXCEEDED : EXIT_OK;
}

/**
 * Writes `content` to `path` atomically (spec #35): write to a sibling temp
 * file first, then `rename()` it into place. `rename` within the same
 * filesystem is atomic on POSIX and Windows alike, so a reader can never
 * observe a partially-written report, and a crash mid-write leaves only an
 * orphaned `.tmp-*` file next to the target rather than a corrupt one AT the
 * target path. No fsync: for a CLI report file (not a database), the
 * rename's atomicity is what actually matters here, and fsync would be
 * over-engineering a guarantee this tool doesn't need (spec #35: "sin
 * sobreingeniería").
 */
async function writeReportFile(path: string, content: string): Promise<void> {
  const tempPath = `${path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  try {
    await writeFile(tempPath, content, "utf8");
    await rename(tempPath, path);
  } catch (err) {
    await rm(tempPath, { force: true }).catch(() => {
      // Best-effort cleanup only - the original error below is what matters.
    });
    throw err;
  }
}

async function main(): Promise<number> {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    if (err instanceof CliArgError) {
      console.error(err.message);
      return EXIT_INVALID_INPUT;
    }
    throw err;
  }

  let result: ScanResult;
  try {
    result = await scan({
      url: args.url,
      ...(args.timeoutMs !== undefined ? { limits: { totalTimeoutMs: args.timeoutMs } } : {})
    });
  } catch (err) {
    if (err instanceof InvalidTargetError) {
      console.error(err.message);
      return EXIT_INVALID_INPUT;
    }
    console.error(err instanceof Error ? err.message : "Unknown scanner failure.");
    return EXIT_SCANNER_FAILURE;
  }

  const report = args.format === "json" ? formatJson(result) : formatHuman(result);

  if (args.output) {
    try {
      await writeReportFile(args.output, report + "\n");
    } catch (err) {
      // Never let a bad --output path (missing directory, no permission)
      // surface a raw stack trace or Node's internal error object - just
      // the message, on stderr, same as every other CLI-level failure.
      console.error(`Could not write report to "${args.output}": ${err instanceof Error ? err.message : "unknown error"}`);
      return EXIT_SCANNER_FAILURE;
    }
    console.error(`Report written to ${args.output}`);
  } else {
    // stdout carries ONLY the report (pure JSON when --format json); all
    // logs/diagnostics go to stderr (spec #40).
    process.stdout.write(report + "\n");
  }

  return determineExitCode(result);
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    console.error(err instanceof Error ? err.message : "Unknown fatal error.");
    process.exitCode = EXIT_SCANNER_FAILURE;
  });
