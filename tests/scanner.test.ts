import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { guessService, runScan, sanitizeBanner, type ScanParams } from "../src/main/core/port-scanner";
import { activeResources, bannerServer, freePort } from "./helpers";

let server: Awaited<ReturnType<typeof bannerServer>>;
beforeAll(async () => {
  server = await bannerServer();
});
afterAll(() => server.close());

const run = (ports: number[], extra: Partial<ScanParams> = {}, shouldStop = () => false) =>
  runScan(
    { target: ["127.0.0.1"], ports, timeout_ms: 300, concurrency: 20, grab_banners: true, ...extra },
    { shouldStop },
  );

describe("runScan", () => {
  it("finds an open port, its banner and a closed port", async () => {
    const closed = await freePort();
    const result = await run([server.port, closed]);
    expect(result.summary).toMatchObject({ open: 1, closed: 1, complete: true });
    const entry = result.open_ports[0]!;
    expect(entry.port).toBe(server.port);
    expect(entry.service).toBe("ssh");
    expect(entry.banner).toMatch(/^SSH-2\.0-TestServer/);
    expect(entry.banner).not.toContain("\x1b"); // control codes stripped
  });

  it("can skip banner grabbing", async () => {
    const result = await run([server.port], { grab_banners: false });
    expect(result.open_ports[0]!.banner).toBeNull();
  });

  it("stops when cancelled and reports the scan as incomplete", async () => {
    const result = await run(Array.from({ length: 2000 }, (_, i) => i + 1), { concurrency: 10 }, () => true);
    expect(result.summary.complete).toBe(false);
    expect(result.summary.open + result.summary.closed + result.summary.filtered).toBe(0);
  });

  it("reports unreachable hosts as filtered within the timeout", async () => {
    const start = performance.now();
    // TEST-NET-1 (192.0.2.0/24) is reserved and never routed.
    const result = await runScan(
      { target: ["192.0.2.1"], ports: [80, 81], timeout_ms: 200, concurrency: 2, grab_banners: false },
      { shouldStop: () => false },
    );
    expect(result.summary.open).toBe(0);
    expect(performance.now() - start).toBeLessThan(2000);
  });
});

describe("helpers", () => {
  it("sanitizeBanner keeps printable ASCII only and caps length", () => {
    expect(sanitizeBanner(Buffer.from([]))).toBeNull();
    expect(sanitizeBanner(Buffer.from([0, 1, 2]))).toBeNull();
    expect(sanitizeBanner(Buffer.from("A".repeat(5000)))).toHaveLength(200);
    expect(sanitizeBanner(Buffer.from("OK\xe9 ready", "latin1"))).toBe("OK ready");
  });

  it("guessService uses banner first, then port", () => {
    expect(guessService(2222, "SSH-2.0-OpenSSH")).toBe("ssh");
    expect(guessService(3306, null)).toBe("mysql");
    expect(guessService(40000, null)).toBe("unknown");
  });
});

describe("leaks", () => {
  it("leaves no sockets or timers open after repeated scans", async () => {
    const ports = [server.port, ...Array.from({ length: 200 }, (_, i) => 20000 + i)];
    await run(ports); // warm-up
    const before = activeResources();
    for (let i = 0; i < 10; i++) await run(ports);
    await new Promise((r) => setTimeout(r, 100));
    expect(activeResources()).toBeLessThanOrEqual(before);
  });

  it("keeps heap memory flat across many scans", async () => {
    const ports = [server.port, ...Array.from({ length: 300 }, (_, i) => 21000 + i)];
    const gc = (globalThis as { gc?: () => void }).gc;
    await run(ports);
    gc?.();
    const baseline = process.memoryUsage().heapUsed;
    for (let i = 0; i < 20; i++) await run(ports);
    gc?.();
    const growth = process.memoryUsage().heapUsed - baseline;
    // Without --expose-gc the number is noisy, so the bound is loose there.
    expect(growth).toBeLessThan(gc ? 2_000_000 : 20_000_000);
  });
});
