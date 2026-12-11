import type { PortScanResult } from "@shared/types";

// Banners come from untrusted services. They are rendered as plain text
// (React escapes them) and the worker already strips control characters.
export function PortScanResults({ result }: { result: PortScanResult }) {
  const s = result.summary;
  const stats: [string, string | number][] = [
    ["Hosts", s.hosts],
    ["Ports / host", s.ports_per_host],
    ["Open", s.open],
    ["Closed", s.closed],
    ["Filtered", s.filtered],
    ["Duration", `${s.duration_s}s`],
  ];
  return (
    <div className="space-y-4">
      <dl className="grid grid-cols-3 gap-3 sm:grid-cols-6">
        {stats.map(([label, value]) => (
          <div key={label} className="rounded border border-line bg-panel p-3">
            <dt className="text-xs text-muted">{label}</dt>
            <dd className="font-mono text-lg">{value}</dd>
          </div>
        ))}
      </dl>
      {!s.complete && (
        <p className="text-sm text-warn">Scan stopped early (cancelled or time limit); results are partial.</p>
      )}
      {result.open_ports.length === 0 ? (
        <p className="text-muted">No open ports found.</p>
      ) : (
        <div className="overflow-x-auto rounded border border-line">
          <table className="w-full text-left text-sm">
            <thead className="bg-panel text-muted">
              <tr>
                <th className="px-3 py-2">Host</th>
                <th className="px-3 py-2">Port</th>
                <th className="px-3 py-2">Service</th>
                <th className="px-3 py-2">Banner</th>
              </tr>
            </thead>
            <tbody className="font-mono">
              {result.open_ports.map((p) => (
                <tr key={`${p.host}:${p.port}`} className="border-t border-line">
                  <td className="px-3 py-2">{p.host}</td>
                  <td className="px-3 py-2 text-accent">{p.port}</td>
                  <td className="px-3 py-2">{p.service}</td>
                  <td className="max-w-md truncate px-3 py-2 text-muted" title={p.banner ?? ""}>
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
