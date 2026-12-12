// Small shared building blocks for result views. All values are rendered as
// text (React escapes them); nothing from a scan or file is ever injected as HTML.
import type { ReactNode } from "react";

export function Stats({ items }: { items: [label: string, value: ReactNode, tone?: string][] }) {
  return (
    <dl className="grid gap-3" style={{ gridTemplateColumns: `repeat(${items.length}, minmax(0, 1fr))` }}>
      {items.map(([label, value, tone]) => (
        <div key={label} className="rounded-xl border border-line bg-panel px-4 py-3">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted">{label}</dt>
          <dd className={`mt-1 truncate font-mono text-xl ${tone ?? ""}`}>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Section({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="space-y-2.5">
      <div className="flex items-baseline justify-between">
        <h3 className="text-sm font-semibold">{title}</h3>
        {aside && <span className="text-xs text-muted">{aside}</span>}
      </div>
      {children}
    </section>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="rounded-xl border border-dashed border-line p-6 text-center text-sm text-muted">{children}</p>;
}

export function Table({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <div className="overflow-hidden rounded-xl border border-line">
      <table className="w-full table-fixed text-left text-sm">
        <thead className="bg-panel text-[11px] uppercase tracking-wider text-muted">
          <tr>
            {head.map((h) => (
              <th key={h} className="px-4 py-2.5 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line font-mono text-[13px]">
          {rows.map((cells, i) => (
            <tr key={i} className="transition hover:bg-panel/60">
              {cells.map((c, j) => (
                <td key={j} className="truncate px-4 py-2.5" title={typeof c === "string" ? c : undefined}>
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const SEVERITY: Record<string, string> = {
  critical: "bg-danger/15 text-danger",
  high: "bg-orange-400/15 text-orange-300",
  medium: "bg-warn/15 text-warn",
  low: "bg-sky-400/15 text-sky-300",
  info: "bg-raised text-muted",
};

function Severity({ level }: { level: string }) {
  return (
    <span className={`shrink-0 rounded-md px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${SEVERITY[level] ?? SEVERITY.info}`}>
      {level}
    </span>
  );
}

/** A finding or alert card: severity, title, body and optional detail lines. */
export function Card({ level, title, meta, children }: { level: string; title: string; meta?: string; children?: ReactNode }) {
  return (
    <div className="rounded-xl border border-line bg-panel p-4">
      <div className="flex items-start gap-3">
        <Severity level={level} />
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex items-baseline justify-between gap-3">
            <p className="text-sm font-medium">{title}</p>
            {meta && <span className="shrink-0 font-mono text-xs text-muted">{meta}</span>}
          </div>
          {children && <div className="space-y-1.5 text-[13px] text-muted">{children}</div>}
        </div>
      </div>
    </div>
  );
}

export function Partial({ show, warning }: { show: boolean; warning?: string | null }) {
  return (
    <>
      {show && <p className="text-sm text-warn">Stopped early (cancelled or time limit). Results are partial.</p>}
      {warning && <p className="text-sm text-warn">{warning}</p>}
    </>
  );
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function Target({ value, confirmed }: { value?: string; confirmed?: string }) {
  if (!value) return null;
  return (
    <div className="space-y-0.5 text-xs text-muted">
      <p>
        Scanned <span className="font-mono text-fg">{value}</span>
      </p>
      {confirmed && (
        <p>
          Public target: polite mode (up to 32 connections, 100 per second). Permission confirmed {confirmed}.
        </p>
      )}
    </div>
  );
}
