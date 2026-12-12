import { useEffect, useState, type ReactNode } from "react";

import { api } from "./api";
import { AboutView } from "./components/about-view";
import { AlertIcon, BugIcon, HistoryIcon, InfoIcon, MailIcon, RadarIcon, ShieldIcon, WaveIcon } from "./components/icons";
import { JobsView } from "./components/jobs-view";
import { ToolRunner } from "./components/tool-runner";
import { UpdateControl } from "./components/update-control";
import { toolManifests } from "./manifests";

type View = { kind: "tool"; id: string } | { kind: "jobs" } | { kind: "about" };

const TOOL_ICONS: Record<string, ReactNode> = {
  "port-scanner": <RadarIcon />,
  "vuln-scanner": <BugIcon />,
  "pcap-analyzer": <WaveIcon />,
  "intrusion-detector": <AlertIcon />,
  "phishing-analyzer": <MailIcon />,
};
const CATEGORIES = ["Recon", "Traffic", "Email"] as const;

function NavItem({ icon, label, active, onClick }: { icon: ReactNode; label: string; active: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition ${
        active ? "bg-raised text-fg" : "text-muted hover:bg-raised/60 hover:text-fg"
      }`}
    >
      <span className={active ? "text-accent" : ""}>{icon}</span>
      {label}
    </button>
  );
}

export function App() {
  const [view, setView] = useState<View>({ kind: "tool", id: toolManifests[0]!.id });
  const [version, setVersion] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void api.appInfo().then((res) => {
      if (!cancelled && res.ok) setVersion(res.data.version);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="flex h-full">
      <aside className="flex w-56 shrink-0 flex-col border-r border-line bg-sidebar px-3 py-5">
        <div className="mb-7 flex items-center gap-2 px-3 text-accent">
          <ShieldIcon />
          <span className="text-sm font-semibold text-fg">Security Hub</span>
        </div>

        {CATEGORIES.map((cat) => (
          <div key={cat} className="mb-4">
            <p className="mb-1 px-3 text-[11px] font-medium uppercase tracking-wider text-muted/70">{cat}</p>
            <nav className="space-y-0.5">
              {toolManifests
                .filter((t) => t.category === cat)
                .map((t) => (
                  <NavItem
                    key={t.id}
                    icon={TOOL_ICONS[t.id]}
                    label={t.name}
                    active={view.kind === "tool" && view.id === t.id}
                    onClick={() => setView({ kind: "tool", id: t.id })}
                  />
                ))}
            </nav>
          </div>
        ))}

        <nav className="mt-2 space-y-0.5 border-t border-line pt-4">
          <NavItem icon={<HistoryIcon />} label="History" active={view.kind === "jobs"} onClick={() => setView({ kind: "jobs" })} />
          <NavItem icon={<InfoIcon />} label="About" active={view.kind === "about"} onClick={() => setView({ kind: "about" })} />
        </nav>

        <div className="mt-auto px-3">
          <UpdateControl version={version} />
        </div>
      </aside>

      <main className="flex-1 overflow-y-auto">
        <div className="mx-auto max-w-4xl px-10 py-10">
          {/* key resets the runner's state when switching tools */}
          {view.kind === "tool" && <ToolRunner key={view.id} toolId={view.id} />}
          {view.kind === "jobs" && <JobsView />}
          {view.kind === "about" && <AboutView />}
        </div>
      </main>
    </div>
  );
}
