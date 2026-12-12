import { useEffect, useState } from "react";

import { api } from "../api";
import { getManifest } from "../manifests";
import type { Job } from "../types";
import { Badge } from "./badges";

export function JobsView() {
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let stopped = false;
    void api.listJobs().then((res) => {
      if (stopped) return;
      if (res.ok) setJobs(res.data);
      else setError(res.error);
    });
    return () => {
      stopped = true;
    };
  }, []);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">History</h1>
        <p className="mt-1 text-sm text-muted">Everything run this session. Cleared when the app closes.</p>
      </header>
      {error && <p className="text-sm text-danger">{error}</p>}
      {jobs?.length === 0 && (
        <p className="rounded-xl border border-dashed border-line p-6 text-center text-sm text-muted">Nothing run yet.</p>
      )}
      {jobs && jobs.length > 0 && (
        <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line">
          {jobs.map((j) => (
            <li key={j.id} className="flex items-center justify-between bg-panel px-4 py-3 text-sm">
              <span className="w-48 font-medium">{getManifest(j.tool)?.name ?? j.tool}</span>
              <span className="text-muted">{new Date(j.created_at * 1000).toLocaleString()}</span>
              <Badge value={j.status} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
