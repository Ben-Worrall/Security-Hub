import type { PortScanResult } from "../types";

// Banners come from untrusted services. They are shown as plain text (React
// escapes them) and the Rust side already strips control characters.
export function PortScanResults({ result }: { result: PortScanResult }) {
  const s = result.summary;
  const stats: [string, string | number, string?][] = [
    ["Open", s.open, "text-accent"],
    ["Closed", s.closed],
    ["Filtered", s.filtered],
    ["Hosts", s.hosts],
    ["Duration", `${s.duration_s}s`],
  ];
  return (
    <div className="space-y-4">
      <dl className="grid grid-cols-5 gap-3">
        {stats.map(([label, value, tone]) => (
          <div key={label} className="rounded-xl border border-line bg-panel px-4 py-3">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-muted">{label}</dt>
            <dd className={`mt-1 font-mono text-xl ${tone ?? ""}`}>{value}</dd>
          </div>
        ))}
      </dl>
      {!s.complete && <p className="text-sm text-warn">Stopped early (cancelled or time limit). Results are partial.</p>}
      {result.open_ports.length === 0 ? (
        <p className="rounded-xl border border-dashed border-line p-6 text-center text-sm text-muted">No open ports found.</p>
      ) : (
        <div className="overflow-hidden rounded-xl border border-line">
          <table className="w-full text-left text-sm">
            <thead className="bg-panel text-[11px] uppercase tracking-wider text-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">Host</th>
                <th className="px-4 py-2.5 font-medium">Port</th>
                <th className="px-4 py-2.5 font-medium">Service</th>
                <th className="px-4 py-2.5 font-medium">Banner</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line font-mono text-[13px]">
              {result.open_ports.map((p) => (
                <tr key={`${p.host}:${p.port}`} className="transition hover:bg-panel/60">
                  <td className="px-4 py-2.5">{p.host}</td>
                  <td className="px-4 py-2.5 text-accent">{p.port}</td>
                  <td className="px-4 py-2.5">{p.service}</td>
                  <td className="max-w-xs truncate px-4 py-2.5 text-muted" title={p.banner ?? ""}>
                    {p.banner ?? "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
