import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PACKAGE_DIR = path.resolve(__dirname, "..");
const SCANNER_CORE_DIST_INDEX = path.resolve(__dirname, "../../../packages/scanner-core/dist/index.js");

/**
 * External-consumer test (spec #P/#Q): every other test in this monorepo
 * that touches scanner-core imports it either by relative path into `src/`
 * (the package's own tests) or through vitest/vite's own bundler-aware
 * resolver, which is more permissive about module resolution than a real
 * downstream consumer's plain `node` runtime would be. This file instead
 * spawns a genuinely separate `node` process, with apps/cli's own
 * node_modules as its resolution root (exactly what an external package
 * depending on "@owasp-web-auditor/scanner-core" would have), and proves
 * two things a unit test cannot:
 *
 * 1. The package's compiled `dist/` output (not TypeScript source) is what
 *    actually gets loaded via the bare specifier, and the intended public
 *    API (scan, normalizeTarget, classifyIp, the ScannerError hierarchy,
 *    SCANNER_VERSION) is present and usable from it.
 * 2. The `exports` field in scanner-core's package.json genuinely restricts
 *    consumers to that public surface - a deep import into an internal
 *    module (e.g. dist/http/request.js) is REJECTED by Node's own package
 *    encapsulation, not merely "discouraged by convention." This matters
 *    because the internal modules (raw request/response handling, TLS
 *    inspection internals) are exactly the surface most likely to change
 *    shape between versions; a consumer accidentally depending on them
 *    would break silently on every patch release if this weren't enforced.
 */
describe("external consumer: @owasp-web-auditor/scanner-core public API surface (spec #P/#Q)", () => {
  it("dist/index.js exists (run `pnpm run build` before this test - it exercises the COMPILED package, not source)", () => {
    expect(existsSync(SCANNER_CORE_DIST_INDEX)).toBe(true);
  });

  it("a plain Node ESM process (no vitest/vite resolver involved) can import the package by specifier and use its documented public API", async () => {
    const script = `
      import { scan, normalizeTarget, classifyIp, InvalidTargetError, ScannerError, SCANNER_VERSION } from "@owasp-web-auditor/scanner-core";
      const assertions = [
        ["scan", typeof scan === "function"],
        ["normalizeTarget", typeof normalizeTarget === "function"],
        ["classifyIp", typeof classifyIp === "function"],
        ["SCANNER_VERSION", typeof SCANNER_VERSION === "string" && SCANNER_VERSION.length > 0],
        ["InvalidTargetError instanceof ScannerError", new InvalidTargetError("x") instanceof ScannerError],
        ["normalizeTarget behaves correctly", normalizeTarget("https://example.com").hostname === "example.com"],
        ["classifyIp behaves correctly", classifyIp("127.0.0.1").blocked === true]
      ];
      const failed = assertions.filter(([, ok]) => !ok).map(([name]) => name);
      if (failed.length > 0) throw new Error("failed: " + failed.join(", "));
      console.log("OK");
    `;
    const { stdout, stderr } = await execFileAsync(process.execPath, ["--input-type=module", "-e", script], {
      cwd: CLI_PACKAGE_DIR,
      timeout: 15_000
    });
    expect(stderr).toBe("");
    expect(stdout.trim()).toBe("OK");
  });

  it("Node's package 'exports' field REJECTS a deep import into an internal (non-exported) dist module", async () => {
    const script = `
      try {
        await import("@owasp-web-auditor/scanner-core/dist/http/request.js");
        console.log("IMPORT_SUCCEEDED");
      } catch (err) {
        console.log("IMPORT_BLOCKED:" + err.code);
      }
    `;
    const { stdout } = await execFileAsync(process.execPath, ["--input-type=module", "-e", script], {
      cwd: CLI_PACKAGE_DIR,
      timeout: 15_000
    });
    expect(stdout.trim()).toBe("IMPORT_BLOCKED:ERR_PACKAGE_PATH_NOT_EXPORTED");
  });

  it("Node's package 'exports' field also rejects a deep import into the raw TypeScript source directory", async () => {
    const script = `
      try {
        await import("@owasp-web-auditor/scanner-core/src/http/request.ts");
        console.log("IMPORT_SUCCEEDED");
      } catch (err) {
        console.log("IMPORT_BLOCKED:" + err.code);
      }
    `;
    const { stdout } = await execFileAsync(process.execPath, ["--input-type=module", "-e", script], {
      cwd: CLI_PACKAGE_DIR,
      timeout: 15_000
    });
    expect(stdout.trim()).toBe("IMPORT_BLOCKED:ERR_PACKAGE_PATH_NOT_EXPORTED");
  });
});
