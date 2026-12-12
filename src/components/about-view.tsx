import { useEffect, useState } from "react";

import { api, type AppInfo } from "../api";

export function AboutView() {
  const [info, setInfo] = useState<AppInfo | null>(null);

  useEffect(() => {
    let stopped = false;
    void api.appInfo().then((res) => {
      if (!stopped && res.ok) setInfo(res.data);
    });
    return () => {
      stopped = true;
    };
  }, []);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">About</h1>
        <p className="mt-1 max-w-xl text-sm text-muted">
          Networking and security tools in one small app. Use them only on networks you own or
          have written permission to test.
        </p>
      </header>

      <div className="rounded-xl border border-line bg-panel p-6 text-sm">
        <p className="font-medium">Safe by default</p>
        <p className="mt-1 text-muted">
          Scans stay on your local networks (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16) unless
          you confirm you own the target or have permission to scan it. Hostnames such as DynDNS names are looked up
          once and the address found is what gets scanned. Multicast, broadcast and reserved addresses are never
          scanned.
        </p>
        <p className="mt-4 font-medium">Files stay on this computer</p>
        <p className="mt-1 text-muted">
          Captures and emails are analysed inside the app and never uploaded. Links and attachments in emails are
          inspected, never opened. Passwords found in captures are always hidden. History is saved only in this
          app's own folder on your computer, and can be deleted from the History page.
        </p>
      </div>

      {info && (
        <dl className="grid gap-4 text-sm sm:grid-cols-2">
          <div className="rounded-xl border border-line bg-panel p-4">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-muted">Version</dt>
            <dd className="mt-1 font-mono">{info.version}</dd>
          </div>
          <div className="rounded-xl border border-line bg-panel p-4">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-muted">Settings file (optional)</dt>
            <dd className="selectable mt-1 break-all font-mono text-xs">{info.settingsPath}</dd>
          </div>
        </dl>
      )}
      {info?.settingsError && <p className="text-sm text-warn">{info.settingsError}. Using safe defaults.</p>}
    </div>
  );
}
