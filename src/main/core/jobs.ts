// Bounded background job runner (in memory, one per server process).
//
// Limits that keep memory bounded:
// - at most `maxConcurrentJobs` jobs run at once; the rest wait in a queue;
// - at most `maxActiveJobs` jobs may be queued or running (else QueueFullError);
// - finished jobs are dropped after `jobTtlMs`, and the store never holds
//   more than `maxStoredJobs` jobs;
// - results larger than `maxResultBytes` are discarded.

import { randomBytes } from "node:crypto";

import type { Job, JobStatus } from "@shared/types";

import type { HubSettings } from "./config";
import { InputError } from "./net";
import type { ServerTool } from "./tools";

export class QueueFullError extends Error {}

type JobRecord = Job & {
  params: Record<string, unknown>;
  cancelled: boolean;
  deadline: number;
  tool: string;
  run: ServerTool["run"] | null;
};

const ACTIVE = new Set<JobStatus>(["queued", "running"]);

export class JobManager {
  private jobs = new Map<string, JobRecord>(); // insertion order = oldest first
  private queue: JobRecord[] = [];
  private running = 0;

  constructor(private settings: HubSettings) {}

  submit(tool: ServerTool, params: Record<string, unknown>): Job {
    this.prune();
    const active = [...this.jobs.values()].filter((j) => ACTIVE.has(j.status)).length;
    if (active >= this.settings.maxActiveJobs) {
      throw new QueueFullError("Too many jobs in progress, try again shortly");
    }
    const job: JobRecord = {
      id: randomBytes(16).toString("base64url"), // unguessable
      tool: tool.manifest.id,
      status: "queued",
      created_at: Date.now() / 1000,
      started_at: null,
      finished_at: null,
      error: null,
      result: null,
      params,
      cancelled: false,
      deadline: 0,
      run: tool.run,
    };
    this.jobs.set(job.id, job);
    this.queue.push(job);
    this.prune();
    this.pump();
    return view(job, false);
  }

  get(id: string): Job | undefined {
    this.prune();
    const job = this.jobs.get(id);
    return job && view(job, true);
  }

  list(limit = 50): Job[] {
    this.prune();
    return [...this.jobs.values()].reverse().slice(0, limit).map((j) => view(j, false));
  }

  cancel(id: string): Job | undefined {
    const job = this.jobs.get(id);
    if (!job) return undefined;
    if (job.status === "queued") {
      this.queue = this.queue.filter((q) => q !== job);
      this.finish(job, "cancelled");
    } else if (job.status === "running") {
      job.cancelled = true; // the tool sees this through ctx.shouldStop()
    }
    return view(job, false);
  }

  private pump(): void {
    while (this.running < this.settings.maxConcurrentJobs && this.queue.length) {
      const job = this.queue.shift()!;
      this.running++;
      void this.execute(job).finally(() => {
        this.running--;
        this.pump();
      });
    }
  }

  private async execute(job: JobRecord): Promise<void> {
    job.status = "running";
    job.started_at = Date.now() / 1000;
    job.deadline = Date.now() + this.settings.jobTimeoutMs;
    const timedOut = () => Date.now() >= job.deadline;
    const ctx = { shouldStop: () => job.cancelled || timedOut() };

    try {
      const result = await job.run!(job.params, ctx);
      if (JSON.stringify(result).length > this.settings.maxResultBytes) {
        job.error = "Result too large";
        this.finish(job, "failed");
      } else if (job.cancelled) {
        job.result = result;
        this.finish(job, "cancelled");
      } else if (timedOut()) {
        job.result = result;
        job.error = "Job hit the time limit; results are partial";
        this.finish(job, "failed");
      } else {
        job.result = result;
        this.finish(job, "succeeded");
      }
    } catch (err) {
      // Details go to the server log only, never to the client.
      if (err instanceof InputError) job.error = err.message;
      else {
        console.error(`Tool ${job.tool} failed for job ${job.id}`, err);
        job.error = "Tool failed unexpectedly (see server log)";
      }
      this.finish(job, "failed");
    }
  }

  private finish(job: JobRecord, status: JobStatus): void {
    job.status = status;
    job.finished_at = Date.now() / 1000;
    // Inputs and the tool reference are no longer needed.
    job.params = {};
    job.run = null;
  }

  private prune(): void {
    const cutoff = Date.now() / 1000 - this.settings.jobTtlMs / 1000;
    for (const [id, job] of this.jobs) {
      if (!ACTIVE.has(job.status) && job.finished_at !== null && job.finished_at < cutoff) this.jobs.delete(id);
    }
    // Over the cap: drop the oldest finished jobs. Active jobs are never
    // dropped, and maxActiveJobs <= maxStoredJobs keeps this bounded.
    let excess = this.jobs.size - this.settings.maxStoredJobs;
    for (const [id, job] of this.jobs) {
      if (excess <= 0) break;
      if (!ACTIVE.has(job.status)) {
        this.jobs.delete(id);
        excess--;
      }
    }
  }
}

function view(job: JobRecord, includeResult: boolean): Job {
  const { id, tool, status, created_at, started_at, finished_at, error, result } = job;
  return { id, tool, status, created_at, started_at, finished_at, error, ...(includeResult ? { result } : {}) };
}
