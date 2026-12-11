import { describe, expect, it } from "vitest";

import { buildSettings } from "../src/main/core/config";
import { InputError } from "../src/main/core/net";
import { getServerTool, validateParams } from "../src/main/core/tools";
import { settings } from "./helpers";

const tool = getServerTool("port-scanner")!;

describe("getServerTool", () => {
  it("finds registered local tools only", () => {
    expect(tool.manifest.id).toBe("port-scanner");
    expect(getServerTool("nope")).toBeUndefined();
    expect(getServerTool("__proto__")).toBeUndefined();
    expect(getServerTool("constructor")).toBeUndefined();
  });
});

describe("validateParams", () => {
  it("applies defaults", () => {
    const clean = validateParams(tool, { target: "127.0.0.1" }, settings());
    expect(clean.target).toEqual(["127.0.0.1"]);
    expect(clean.ports).toHaveLength(1024);
    expect(clean.timeout_ms).toBe(500);
  });

  it.each([
    {},
    { target: "8.8.8.8" },
    { target: "127.0.0.1", unknown: 1 },
    { target: "127.0.0.1", timeout_ms: 10 },
    { target: "127.0.0.1", concurrency: 10_000 },
    { target: "127.0.0.1", concurrency: 1.5 },
    { target: "127.0.0.1", concurrency: true },
    { target: "127.0.0.1", grab_banners: "yes" },
    { target: "127.0.0.1", timeout_ms: "500" },
    JSON.parse('{"target":"127.0.0.1","__proto__":{"x":1}}'),
  ])("rejects %j", (params) => {
    expect(() => validateParams(tool, params, settings())).toThrow(InputError);
  });

  it.each([null, ["127.0.0.1"], "127.0.0.1"])("rejects non-object params %j", (params) => {
    expect(() => validateParams(tool, params, settings())).toThrow(InputError);
  });

  it("enforces the probe limit", () => {
    expect(() =>
      validateParams(tool, { target: "127.0.0.1", ports: "1-1000" }, settings({ maxProbesPerJob: 100 })),
    ).toThrow(/probes/);
  });
});

describe("buildSettings", () => {
  it.each([
    { maxProbesPerJob: 0 },
    { maxProbesPerJob: "5" },
    { unknownSetting: 1 },
    { allowedTargets: 5 },
    { maxStoredJobs: 1, maxActiveJobs: 5 },
  ])("rejects %j", (bad) => {
    expect(() => buildSettings(bad)).toThrow();
  });

  it.each([null, [], "x"])("rejects non-object %j", (bad) => {
    expect(() => buildSettings(bad)).toThrow();
  });
});
