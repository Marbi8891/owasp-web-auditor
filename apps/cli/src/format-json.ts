import type { ScanResult } from "@owasp-web-auditor/contracts";

/**
 * Stable, documented JSON shape (spec #40): exactly the ScanResult contract,
 * pretty-printed. No log lines are ever mixed into this string - callers
 * writing this to stdout get pure, parseable JSON.
 */
export function formatJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}
