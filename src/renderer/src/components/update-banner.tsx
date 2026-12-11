import { useEffect, useState } from "react";

import type { UpdateStatus } from "@shared/api";

export function UpdateBanner() {
  const [status, setStatus] = useState<UpdateStatus>({ state: "idle" });

  // Unsubscribes on unmount, so the listener is never registered twice.
  useEffect(() => window.hub.onUpdateStatus(setStatus), []);

  if (status.state === "downloading") {
    return <div className="border-b border-line bg-panel px-8 py-2 text-sm text-muted">Downloading update… {status.percent}%</div>;
  }
  if (status.state !== "ready") return null;
  return (
    <div className="flex items-center justify-between border-b border-accent/40 bg-panel px-8 py-2 text-sm">
      <span>Version {status.version} is ready to install.</span>
      <button
        type="button"
        onClick={() => void window.hub.installUpdate()}
        className="rounded bg-accent px-3 py-1 font-medium text-bg"
      >
        Restart and update
      </button>
    </div>
  );
}
