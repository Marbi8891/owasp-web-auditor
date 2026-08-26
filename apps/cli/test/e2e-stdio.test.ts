import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_ENTRY = path.resolve(__dirname, "../src/index.ts");
const TSX_BIN = path.resolve(__dirname, "../../../node_modules/.bin/tsx");

/**
 * Real end-to-end process tests for the CLI's stdout/stderr contract (spec
 * #33): `--format json` must put ONLY valid, parseable JSON on stdout -
 * every log line, diagnostic, or "report written to..." notice goes to
 * stderr instead. This can only be proven by actually spawning the process
 * and inspecting its two streams separately - a unit test calling
 * `formatJson()` directly cannot catch a stray `console.log` anywhere else
 * in the CLI's startup path.
 *
 * Targets a loopback address that the safe-target policy blocks by design
 * (127.0.0.1) - this is deliberate: it keeps the test fully offline and
 * fast while still exercising a real `scan()` invocation end-to-end
 * (acquisition fails safely, producing a well-formed FAILED ScanResult, per
 * the fail-closed invariants tested elsewhere).
 */
describe("CLI end-to-end: stdout/stderr contract (spec #33)", () => {
  const tempDirs: string[] = [];
  afterEach(() => {
    for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  async function runCli(args: string[]): Promise<{ stdout: string; stderr: string; code: number }> {
    try {
      const { stdout, stderr } = await execFileAsync(TSX_BIN, [CLI_ENTRY, ...args], { timeout: 15_000 });
      return { stdout, stderr, code: 0 };
    } catch (err) {
      const e = err as { stdout?: string; stderr?: string; code?: number };
      return { stdout: e.stdout ?? "", stderr: e.stderr ?? "", code: e.code ?? -1 };
    }
  }

  it("--format json: stdout is ONLY valid JSON - JSON.parse succeeds on the exact stdout content", async () => {
    const { stdout, code } = await runCli(["--url", "http://127.0.0.1:9/", "--format", "json"]);
    expect(code).toBe(3); // blocked target -> scan status FAILED -> EXIT_SCANNER_FAILURE
    expect(() => JSON.parse(stdout)).not.toThrow();
    const parsed = JSON.parse(stdout);
    expect(parsed.status).toBe("FAILED");
  }, 20_000);

  it("--format json: nothing at all is written to stdout when there's an argument error - the message goes to stderr, exit code 2", async () => {
    const { stdout, stderr, code } = await runCli(["--format", "json"]); // missing --url
    expect(code).toBe(2);
    expect(stdout).toBe("");
    expect(stderr.length).toBeGreaterThan(0);
    expect(stderr).not.toMatch(/\bat\s+.*\(.*:\d+:\d+\)/); // no stack-trace-shaped lines
  }, 20_000);

  it("--output writes the report to the file (not stdout), and the confirmation notice goes to stderr", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "owasp-web-auditor-e2e-"));
    tempDirs.push(dir);
    const outputPath = path.join(dir, "report.json");

    const { stdout, stderr, code } = await runCli(["--url", "http://127.0.0.1:9/", "--format", "json", "--output", outputPath]);
    expect(code).toBe(3);
    expect(stdout).toBe("");
    expect(stderr).toContain(outputPath);

    const fileContent = readFileSync(outputPath, "utf8");
    expect(() => JSON.parse(fileContent)).not.toThrow();
    // No leftover temp file from the atomic-write rename (index.ts's
    // writeReportFile) - confirms the rename actually happened, not a copy.
    const { readdirSync } = await import("node:fs");
    const leftovers = readdirSync(dir).filter((f) => f.includes(".tmp-"));
    expect(leftovers).toEqual([]);
  }, 20_000);

  it("an unwritable --output path (nonexistent directory) fails cleanly: exit 3, a plain message on stderr, no stack trace, no partial file", async () => {
    const { stdout, stderr, code } = await runCli([
      "--url",
      "http://127.0.0.1:9/",
      "--output",
      "/this/directory/does/not/exist/report.json"
    ]);
    expect(code).toBe(3);
    expect(stdout).toBe("");
    expect(stderr).toMatch(/could not write report/i);
    expect(stderr).not.toMatch(/\bat\s+.*\(.*:\d+:\d+\)/);
  }, 20_000);

  it("a duplicate flag is rejected with exit code 2 and a clear stderr message, nothing on stdout", async () => {
    const { stdout, stderr, code } = await runCli([
      "--url",
      "http://127.0.0.1:9/",
      "--url",
      "http://127.0.0.1:9/"
    ]);
    expect(code).toBe(2);
    expect(stdout).toBe("");
    expect(stderr.toLowerCase()).toContain("duplicate");
  }, 20_000);

  it("human format: the report goes to stdout, and produces the honest zero-coverage framing for a fully-blocked target", async () => {
    const { stdout, code } = await runCli(["--url", "http://127.0.0.1:9/"]);
    expect(code).toBe(3);
    expect(stdout).toContain("NOT AVAILABLE");
    expect(stdout).not.toMatch(/Security score:\s*100\/100/);
  }, 20_000);
});
