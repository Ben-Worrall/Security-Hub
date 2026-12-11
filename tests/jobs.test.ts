import { describe, expect, it, vi } from "vitest";

import { getManifest } from "@shared/manifests";

import { JobManager, QueueFullError } from "../src/main/core/jobs";
import type { ServerTool } from "../src/main/core/tools";
import { settings } from "./helpers";

const fakeTool = (run: ServerTool["run"]): ServerTool => ({ manifest: getManifest("port-scanner")!, run });

const settle = async (jobs: JobManager) => {
  for (let i = 0; i < 200; i++) {
    if (jobs.list(10_000).every((j) => j.status !== "queued" && j.status !== "running")) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("jobs did not finish");
};

describe("JobManager", () => {
  it("never stores more than maxStoredJobs", async () => {
    const jobs = new JobManager(settings({ maxStoredJobs: 5, maxActiveJobs: 5 }));
    const tool = fakeTool(async () => ({ ok: true }));
    for (let i = 0; i < 50; i++) {
      jobs.submit(tool, {});
      await settle(jobs);
    }
    expect(jobs.list(10_000).length).toBeLessThanOrEqual(5);
  });

  it("limits active jobs (queue full)", () => {
    const jobs = new JobManager(settings({ maxActiveJobs: 2, maxConcurrentJobs: 1 }));
    const never = fakeTool(() => new Promise(() => {}));
    jobs.submit(never, {});
    jobs.submit(never, {});
    expect(() => jobs.submit(never, {})).toThrow(QueueFullError);
  });

  it("runs at most maxConcurrentJobs at once", async () => {
    const jobs = new JobManager(settings({ maxConcurrentJobs: 2 }));
    let running = 0;
    let peak = 0;
    const tool = fakeTool(async () => {
      peak = Math.max(peak, ++running);
      await new Promise((r) => setTimeout(r, 20));
      running--;
      return {};
    });
    for (let i = 0; i < 6; i++) jobs.submit(tool, {});
    await settle(jobs);
    expect(peak).toBe(2);
  });

  it("hides internal error details from the UI", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const jobs = new JobManager(settings());
    const job = jobs.submit(
      fakeTool(async () => {
        throw new Error("secret internal path /etc/shadow");
      }),
      {},
    );
    await settle(jobs);
    expect(jobs.get(job.id)!.status).toBe("failed");
    expect(jobs.get(job.id)!.error).not.toContain("shadow");
    spy.mockRestore();
  });

  it("drops oversized results", async () => {
    const jobs = new JobManager(settings());
    const job = jobs.submit(fakeTool(async () => ({ data: "x".repeat(3 * 1024 * 1024) })), {});
    await settle(jobs);
    expect(jobs.get(job.id)).toMatchObject({ status: "failed", result: null, error: "Result too large" });
  });

  it("cancels queued and running jobs", async () => {
    const jobs = new JobManager(settings({ maxConcurrentJobs: 1 }));
    const tool = fakeTool(async (_p, ctx) => {
      while (!ctx.shouldStop()) await new Promise((r) => setTimeout(r, 5));
      return {};
    });
    const running = jobs.submit(tool, {});
    const queued = jobs.submit(tool, {});
    jobs.cancel(queued.id);
    jobs.cancel(running.id);
    await settle(jobs);
    expect(jobs.get(running.id)!.status).toBe("cancelled");
    expect(jobs.get(queued.id)!.status).toBe("cancelled");
  });

  it("marks jobs that hit the time limit as failed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const jobs = new JobManager(settings({ jobTimeoutSeconds: 5 }));
      const job = jobs.submit(
        fakeTool(async (_p, ctx) => {
          vi.advanceTimersByTime(6000);
          expect(ctx.shouldStop()).toBe(true);
          return {};
        }),
        {},
      );
      await settle(jobs);
      expect(jobs.get(job.id)!.status).toBe("failed");
      expect(jobs.get(job.id)!.error).toMatch(/time limit/);
    } finally {
      vi.useRealTimers();
    }
  });

  it("generates unguessable job ids", () => {
    const jobs = new JobManager(settings({ maxActiveJobs: 10 }));
    const tool = fakeTool(async () => ({}));
    const ids = new Set(Array.from({ length: 5 }, () => jobs.submit(tool, {}).id));
    expect(ids.size).toBe(5);
    for (const id of ids) expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });
});
