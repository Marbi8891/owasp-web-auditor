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

  it("rejects a negative --timeout", () => {
    expect(() => parseArgs(["--url", "https://example.com", "--timeout", "-1000"])).toThrow(CliArgError);
  });

  it("rejects --timeout 0", () => {
    expect(() => parseArgs(["--url", "https://example.com", "--timeout", "0"])).toThrow(CliArgError);
  });

  it("rejects a NaN-producing --timeout (e.g. empty/garbage)", () => {
    expect(() => parseArgs(["--url", "https://example.com", "--timeout", "NaN"])).toThrow(CliArgError);
  });

  it("rejects an Infinity --timeout", () => {
    expect(() => parseArgs(["--url", "https://example.com", "--timeout", "Infinity"])).toThrow(CliArgError);
  });

  it("rejects a duplicate --url with a clear error, not silent last-wins", () => {
    expect(() => parseArgs(["--url", "https://a.example", "--url", "https://b.example"])).toThrow(
      /duplicate/i
    );
  });

  it("rejects a duplicate --format", () => {
    expect(() =>
      parseArgs(["--url", "https://example.com", "--format", "json", "--format", "human"])
    ).toThrow(/duplicate/i);
  });

  it("rejects a duplicate --timeout", () => {
    expect(() =>
      parseArgs(["--url", "https://example.com", "--timeout", "1000", "--timeout", "2000"])
    ).toThrow(/duplicate/i);
  });

  it("rejects a duplicate --output", () => {
    expect(() =>
      parseArgs(["--url", "https://example.com", "--output", "a.json", "--output", "b.json"])
    ).toThrow(/duplicate/i);
  });

  it("a missing --url value (flag is the last argument) is reported as the standard 'required' error, not a crash", () => {
    expect(() => parseArgs(["--url"])).toThrow(CliArgError);
  });
});
