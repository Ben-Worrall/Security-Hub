import { useState } from "react";

import { toolManifests } from "@shared/manifests";

import { AboutView } from "./components/about-view";
import { JobsView } from "./components/jobs-view";
import { ToolRunner } from "./components/tool-runner";
import { UpdateBanner } from "./components/update-banner";

type View = { kind: "tool"; id: string } | { kind: "jobs" } | { kind: "about" };

export function App() {
  const [view, setView] = useState<View>({ kind: "tool", id: toolManifests[0]!.id });

  const navItem = (label: string, target: View, active: boolean) => (
    <button
      key={label}
      type="button"
      onClick={() => setView(target)}
      className={`w-full rounded px-3 py-2 text-left text-sm ${active ? "bg-panel text-fg" : "text-muted hover:text-fg"}`}
    >
      {label}
    </button>
  );

  return (
    <div className="flex h-full">
      <aside className="flex w-56 shrink-0 flex-col gap-6 border-r border-line p-4">
        <p className="font-mono text-accent">~/security-hub</p>
        <nav className="space-y-1">
          <p className="px-3 text-xs uppercase tracking-wide text-muted">Tools</p>
          {toolManifests.map((t) =>
            navItem(t.name, { kind: "tool", id: t.id }, view.kind === "tool" && view.id === t.id),
          )}
        </nav>
        <nav className="space-y-1">
          {navItem("Job history", { kind: "jobs" }, view.kind === "jobs")}
          {navItem("About", { kind: "about" }, view.kind === "about")}
        </nav>
      </aside>
      <main className="flex-1 overflow-y-auto">
        <UpdateBanner />
        <div className="mx-auto max-w-4xl p-8">
          {/* key resets the runner's state when switching tools */}
          {view.kind === "tool" && <ToolRunner key={view.id} toolId={view.id} />}
          {view.kind === "jobs" && <JobsView />}
          {view.kind === "about" && <AboutView />}
        </div>
      </main>
    </div>
  );
}
