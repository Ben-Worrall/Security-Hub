import { useEffect, useState } from "react";

import type { AppInfo } from "@shared/api";

export function AboutView() {
  const [info, setInfo] = useState<AppInfo | null>(null);

  useEffect(() => {
    let stopped = false;
    void window.hub.appInfo().then((i) => {
      if (!stopped) setInfo(i);
    });
    return () => {
      stopped = true;
    };
  }, []);

  return (
    <div className="space-y-6">
      <h1 className="text-3xl font-semibold">About</h1>
      <p className="max-w-2xl text-muted">
        A desktop toolkit of networking and security tools I built while learning. Use it only on
        networks you own or have written permission to test. By default, scans are limited to
        private lab ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
      </p>
      {info && (
        <dl className="space-y-2 text-sm">
          <div>
            <dt className="text-muted">Version</dt>
            <dd className="font-mono">{info.version}</dd>
          </div>
          <div>
            <dt className="text-muted">Settings file (optional)</dt>
            <dd className="break-all font-mono">{info.settingsPath}</dd>
          </div>
          {info.settingsError && <p className="text-warn">{info.settingsError}. Using safe defaults.</p>}
        </dl>
      )}
    </div>
  );
}
