import { describe, expect, it } from "vitest";

import { parseAllowlist } from "../src/main/core/config";
import { InputError, parsePorts, parseTarget } from "../src/main/core/net";

const ALLOWED = parseAllowlist("127.0.0.0/8,192.168.0.0/16");

describe("parseTarget", () => {
  it("accepts a single IP", () => {
    expect(parseTarget("192.168.1.5", ALLOWED, 256)).toEqual(["192.168.1.5"]);
  });

  it("expands a CIDR range to its hosts", () => {
    expect(parseTarget("192.168.1.0/30", ALLOWED, 256)).toEqual(["192.168.1.1", "192.168.1.2"]);
    expect(parseTarget("192.168.1.4/31", ALLOWED, 256)).toEqual(["192.168.1.4", "192.168.1.5"]);
  });

  it.each([
    "8.8.8.8", // public
    "192.169.0.1", // just outside
    "0.0.0.0/0", // everything
    "192.0.0.0/8", // overlaps but not inside
  ])("rejects %s (outside allowlist or too large)", (t) => {
    expect(() => parseTarget(t, ALLOWED, 256)).toThrow(InputError);
  });

  it.each(["example.com", "localhost", "", "192.168.1.1; rm -rf /", "::1", "192.168.01.1", "1.2.3", "1.2.3.4/33", "1.2.3.4/8/8", 123, null])(
    "rejects junk input %s",
    (t) => {
      expect(() => parseTarget(t, ALLOWED, 256)).toThrow(InputError);
    },
  );

  it("refuses huge ranges without expanding them", () => {
    const start = performance.now();
    expect(() => parseTarget("127.0.0.0/8", ALLOWED, 256)).toThrow(/too large/);
    expect(performance.now() - start).toBeLessThan(50); // never built 16M entries
  });
});

describe("parsePorts", () => {
  it("parses lists and ranges, de-duplicated and sorted", () => {
    expect(parsePorts("22, 80,8000-8002,22")).toEqual([22, 80, 8000, 8001, 8002]);
  });

  it.each(["0", "65536", "10-5", "1--5", "a", "80;ls", "", "-", "1-", "1-2-3", 80, "1,".repeat(300)])(
    "rejects %s",
    (spec) => {
      expect(() => parsePorts(spec)).toThrow(InputError);
    },
  );

  it("enforces the port count limit", () => {
    expect(() => parsePorts("1-65535", 100)).toThrow(/Too many/);
  });
});

describe("parseAllowlist", () => {
  it.each(["not-a-network", "192.168.1.1/16", " , ", "10.0.0.0", "10.0.0.0/33"])("rejects %s", (raw) => {
    expect(() => parseAllowlist(raw)).toThrow();
  });
});
