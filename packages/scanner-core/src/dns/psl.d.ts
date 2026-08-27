/**
 * Minimal ambient declaration for the `psl` package (Public Suffix List
 * parser). `psl` ships its own `.d.ts`, but its `package.json` "exports"
 * map has no explicit "types" condition, which this project's strict
 * NodeNext module resolution cannot follow - so this local declaration
 * covers just the one function this codebase actually calls
 * (`dns/inspect.ts`'s `buildCaaLookupChain`), rather than pulling in psl's
 * full, wider surface untyped.
 */
declare module "psl" {
  export type ParsedDomain = {
    input: string;
    tld: string | null;
    sld: string | null;
    domain: string | null;
    subdomain: string | null;
    listed: boolean;
  };

  export type ParseErrorResult = {
    input: string;
    error: { code: string; message: string };
  };

  export function parse(input: string): ParsedDomain | ParseErrorResult;
}
