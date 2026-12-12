import { useCallback, useEffect, useState } from "react";

import { api } from "../api";
import { getManifest } from "../manifests";
import type { HistoryEntry, Job, ScanDiff } from "../types";
import { Badge } from "./badges";
import { Empty, Section, Table } from "./ui";
import { ResultPanel } from "./tool-runner";

const COMPARABLE = new Set(["port-scanner", "vuln-scanner"]);
const toolName = (id: string) => getManifest(id)?.name ?? id;
const ports = (n: number) => `${n} open port${n === 1 ? "" : "s"}`;
const when = (secs: number) => new Date(secs * 1000).toLocaleString();

type Loaded = Awaited<ReturnType<typeof fetchAll>>;
const fetchAll = () => Promise.all([api.listHistory(), api.listJobs()]);

type Mode = { kind: "list" } | { kind: "open"; job: Job } | { kind: "compare"; diff: ScanDiff; a: HistoryEntry; b: HistoryEntry };

export function JobsView() {
  const [entries, setEntries] = useState<HistoryEntry[] | null>(null);
  const [running, setRunning] = useState<Job[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [selected, setSelected] = useState<string[]>([]);
  const [mode, setMode] = useState<Mode>({ kind: "list" });
  const [error, setError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const apply = useCallback(([hist, jobs]: Loaded) => {
    if (hist.ok) setEntries(hist.data);
    else setError(hist.error);
    if (jobs.ok) setRunning(jobs.data.filter((j) => j.status === "queued" || j.status === "running"));
  }, []);
  const load = useCallback(async () => apply(await fetchAll()), [apply]);

  // Replies that arrive after leaving the page are ignored.
  useEffect(() => {
    let stopped = false;
    void api.appInfo().then((res) => {
      if (!stopped && res.ok) setEnabled(res.data.historyEnabled);
    });
    void fetchAll().then((r) => !stopped && apply(r));
    return () => {
      stopped = true;
    };
  }, [apply]);

  // While something is running, refresh now and then so it moves into the list when done.
  useEffect(() => {
    if (running.length === 0 || mode.kind !== "list") return;
    let stopped = false;
    const timer = setInterval(() => void fetchAll().then((r) => !stopped && apply(r)), 2000);
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }, [running.length, mode.kind, apply]);

  async function open(id: string) {
    setError(null);
    const res = await api.getJob(id);
    if (res.ok) setMode({ kind: "open", job: res.data });
    else setError(res.error);
  }

  async function remove(id: string) {
    const res = await api.deleteHistory(id);
    if (!res.ok) return setError(res.error);
    setSelected((s) => s.filter((x) => x !== id));
    await load();
  }

  async function clearAll() {
    if (!confirmClear) return setConfirmClear(true);
    setConfirmClear(false);
    const res = await api.clearHistory();
    if (!res.ok) return setError(res.error);
    setSelected([]);
    await load();
  }

  async function compare() {
    const [a, b] = selected.map((id) => entries?.find((e) => e.id === id));
    if (!a || !b) return;
    setError(null);
    const res = await api.compareScans(a.id, b.id);
    if (!res.ok) return setError(res.error);
    // Older scan first, matching how the backend compares them.
    const [older, newer] = a.created_at <= b.created_at ? [a, b] : [b, a];
    setMode({ kind: "compare", diff: res.data, a: older, b: newer });
  }

  function toggle(e: HistoryEntry) {
    setSelected((s) => {
      if (s.includes(e.id)) return s.filter((x) => x !== e.id);
      // Only scans of the same kind can be compared; start over otherwise.
      const first = entries?.find((x) => x.id === s[0]);
      if (first && first.tool !== e.tool) return [e.id];
      return [...s, e.id].slice(-2);
    });
  }

  if (mode.kind !== "list") {
    return (
      <div className="space-y-6">
        <button type="button" onClick={() => setMode({ kind: "list" })} className="text-sm text-muted transition hover:text-fg">
          ← Back to history
        </button>
        {mode.kind === "open" && (
          <>
            <header>
              <h1 className="text-2xl font-semibold tracking-tight">{toolName(mode.job.tool)}</h1>
              <p className="mt-1 text-sm text-muted">{when(mode.job.created_at)}</p>
            </header>
            <ResultPanel job={mode.job} />
          </>
        )}
        {mode.kind === "compare" && <DiffView diff={mode.diff} a={mode.a} b={mode.b} />}
      </div>
    );
  }

  const canCompare = selected.length === 2;

  return (
    <div className="space-y-6">
      <header className="flex items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">History</h1>
          <p className="mt-1 text-sm text-muted">
            {enabled
              ? "Saved on this computer only (last 200 runs). Tick two scans of the same kind to compare them."
              : "Saving history is switched off in settings.json. Only this session's runs are kept."}
          </p>
        </div>
        {entries && entries.length > 0 && (
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              disabled={!canCompare}
              onClick={() => void compare()}
              className="rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-bg transition hover:brightness-110 disabled:opacity-40"
            >
              Compare selected
            </button>
            <button
              type="button"
              onClick={() => void clearAll()}
              onBlur={() => setConfirmClear(false)}
              className={`rounded-lg border px-3 py-1.5 text-xs transition ${
                confirmClear ? "border-danger/60 text-danger" : "border-line text-muted hover:text-fg"
              }`}
            >
              {confirmClear ? "Click again to delete all" : "Clear all"}
            </button>
          </div>
        )}
      </header>

      {error && <p className="text-sm text-danger">{error}</p>}

      {running.length > 0 && (
        <Section title="Running">
          <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line">
            {running.map((j) => (
              <li key={j.id} className="flex items-center justify-between bg-panel px-4 py-3 text-sm">
                <span className="font-medium">{toolName(j.tool)}</span>
                <Badge value={j.status} />
              </li>
            ))}
          </ul>
        </Section>
      )}

      {entries?.length === 0 && running.length === 0 && <Empty>Nothing saved yet. Finished runs appear here.</Empty>}

      {entries && entries.length > 0 && (
        <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line">
          {entries.map((e) => {
            const comparable = COMPARABLE.has(e.tool);
            return (
              <li key={e.id} className="flex items-center gap-3 bg-panel px-4 py-3 text-sm">
                <input
                  type="checkbox"
                  aria-label={`Select ${toolName(e.tool)} from ${when(e.created_at)} to compare`}
                  disabled={!comparable}
                  checked={selected.includes(e.id)}
                  onChange={() => toggle(e)}
                  className={`h-4 w-4 shrink-0 accent-[var(--color-accent)] ${comparable ? "" : "invisible"}`}
                />
                <button type="button" onClick={() => void open(e.id)} className="min-w-0 flex-1 text-left">
                  <span className="block font-medium hover:text-accent">{toolName(e.tool)}</span>
                  <span className="block truncate text-xs text-muted">{e.label}</span>
                </button>
                <span className="shrink-0 text-xs text-muted">{when(e.created_at)}</span>
                <Badge value={e.status} />
                <button
                  type="button"
                  aria-label="Delete"
                  title="Delete"
                  onClick={() => void remove(e.id)}
                  className="shrink-0 rounded px-1.5 text-muted transition hover:text-danger"
                >
                  ×
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

function DiffView({ diff, a, b }: { diff: ScanDiff; a: HistoryEntry; b: HistoryEntry }) {
  const port = (p: { host: string; port: number }) => `${p.host}:${p.port}`;
  const nothing =
    diff.opened.length + diff.closed.length + diff.changed.length + diff.new_findings.length + diff.fixed_findings.length === 0;
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">What changed</h1>
        <p className="mt-1 text-sm text-muted">
          {toolName(a.tool)}: {when(a.created_at)} → {when(b.created_at)}
        </p>
        <p className="mt-1 truncate text-xs text-muted">
          {a.label} → {b.label}
        </p>
      </header>
      {!diff.same_target && <p className="text-sm text-warn">These scans were of different targets, so differences may not be real changes.</p>}
      {!diff.both_complete && (
        <p className="text-sm text-warn">One of the scans didn't finish, so a "closed" port may just not have been checked.</p>
      )}
      {nothing && <Empty>No changes. {ports(diff.unchanged)} the same in both scans.</Empty>}
      {diff.opened.length > 0 && (
        <Section title="Newly open" aside={`${diff.opened.length}`}>
          <Table head={["Port", "Service", "Banner"]} rows={diff.opened.map((p) => [<span className="text-danger">{port(p)}</span>, p.service, p.banner ?? "—"])} />
        </Section>
      )}
      {diff.closed.length > 0 && (
        <Section title="No longer open" aside={`${diff.closed.length}`}>
          <Table head={["Port", "Service", "Banner"]} rows={diff.closed.map((p) => [<span className="text-accent">{port(p)}</span>, p.service, p.banner ?? "—"])} />
        </Section>
      )}
      {diff.changed.length > 0 && (
        <Section title="Service changed" aside={`${diff.changed.length}`}>
          <Table
            head={["Port", "Before", "After"]}
            rows={diff.changed.map((c) => [port(c.after), c.before.banner ?? c.before.service, c.after.banner ?? c.after.service])}
          />
        </Section>
      )}
      {diff.new_findings.length > 0 && (
        <Section title="New findings" aside={`${diff.new_findings.length}`}>
          <Table head={["Severity", "Finding", "Where"]} rows={diff.new_findings.map((f) => [f.severity, f.title, port(f)])} />
        </Section>
      )}
      {diff.fixed_findings.length > 0 && (
        <Section title="Fixed findings" aside={`${diff.fixed_findings.length}`}>
          <Table head={["Severity", "Finding", "Where"]} rows={diff.fixed_findings.map((f) => [f.severity, f.title, port(f)])} />
        </Section>
      )}
      {!nothing && <p className="text-xs text-muted">{ports(diff.unchanged)} unchanged.</p>}
    </div>
  );
}
