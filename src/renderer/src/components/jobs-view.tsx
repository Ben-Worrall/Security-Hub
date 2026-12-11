import { useEffect, useState } from "react";

import type { Job } from "@shared/types";

import { Badge } from "./badges";

export function JobsView() {
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let stopped = false;
    void window.hub.listJobs().then((res) => {
      if (stopped) return;
      if (res.ok) setJobs(res.data);
      else setError(res.error);
    });
    return () => {
      stopped = true;
    };
  }, []);

  return (
    <div className="space-y-4">
      <h1 className="text-3xl font-semibold">Job history</h1>
      <p className="text-sm text-muted">Kept in memory for this session only (cleared when the app closes).</p>
      {error && <p className="text-danger">{error}</p>}
      {jobs?.length === 0 && <p className="text-muted">No jobs yet.</p>}
      {jobs && jobs.length > 0 && (
        <ul className="divide-y divide-line rounded border border-line">
          {jobs.map((j) => (
            <li key={j.id} className="flex items-center justify-between px-4 py-2 text-sm">
              <span className="font-mono">{j.tool}</span>
              <span className="text-muted">{new Date(j.created_at * 1000).toLocaleString()}</span>
              <Badge value={j.status} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
