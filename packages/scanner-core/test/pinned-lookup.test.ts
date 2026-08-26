import { describe, expect, it, vi } from "vitest";
import { pinnedLookup } from "../src/http/pinned-lookup.js";

describe("pinnedLookup (spec #8/#58: NEVER a second, independent resolution)", () => {
  it("always returns the pinned address, ignoring whatever hostname it is asked to resolve", () => {
    const lookup = pinnedLookup({ address: "93.184.216.34", family: 4 });
    const callback = vi.fn();

    lookup("totally-different-hostname.example", {}, callback);

    expect(callback).toHaveBeenCalledWith(null, "93.184.216.34", 4);
  });

  it("honors the `all: true` calling convention some Node internals use", () => {
    const lookup = pinnedLookup({ address: "2606:4700:4700::1111", family: 6 });
    const callback = vi.fn();

    lookup("whatever.example", { all: true }, callback);

    expect(callback).toHaveBeenCalledWith(null, [{ address: "2606:4700:4700::1111", family: 6 }]);
  });

  it("ignores the numeric family-only calling form and still returns the pinned address", () => {
    const lookup = pinnedLookup({ address: "127.0.0.1", family: 4 });
    const callback = vi.fn();

    // Some callers invoke lookup(hostname, family, callback) with a bare number.
    lookup("whatever.example", 4, callback);

    expect(callback).toHaveBeenCalledWith(null, "127.0.0.1", 4);
  });
});
