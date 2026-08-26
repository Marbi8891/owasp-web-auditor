import { describe, expect, it } from "vitest";
import { CliArgError, parseArgs } from "../src/args.js";

describe("parseArgs", () => {
  it("parses a minimal --url", () => {
    expect(parseArgs(["--url", "https://example.com"])).toEqual({ url: "https://example.com", format: "human" });
  });

  it("parses --format json", () => {
    expect(parseArgs(["--url", "https://example.com", "--format", "json"]).format).toBe("json");
  });

  it("rejects an invalid --format", () => {
    expect(() => parseArgs(["--url", "https://example.com", "--format", "xml"])).toThrow(CliArgError);
  });

  it("requires --url", () => {
    expect(() => parseArgs([])).toThrow(CliArgError);
  });

  it("parses --output and --timeout", () => {
    const args = parseArgs(["--url", "https://example.com", "--output", "report.json", "--timeout", "5000"]);
    expect(args.output).toBe("report.json");
    expect(args.timeoutMs).toBe(5000);
  });

  it("rejects an unknown flag", () => {
    expect(() => parseArgs(["--bogus"])).toThrow(CliArgError);
  });

  it("rejects a non-numeric --timeout", () => {
    expect(() => parseArgs(["--url", "https://example.com", "--timeout", "soon"])).toThrow(CliArgError);
  });
});
