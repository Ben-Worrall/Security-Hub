import type { PortScanResult } from "../types";
import { Empty, Partial, Stats, Table } from "./ui";

// Banners come from untrusted services. They are shown as plain text (React
// escapes them) and the Rust side already strips control characters.
export function PortScanResults({ result }: { result: PortScanResult }) {
  const s = result.summary;
  return (
    <div className="space-y-4">
      <Stats
        items={[
          ["Open", s.open, "text-accent"],
          ["Closed", s.closed],
          ["Filtered", s.filtered],
          ["Hosts", s.hosts],
          ["Duration", `${s.duration_s}s`],
        ]}
      />
      <Partial show={!s.complete} />
      {result.open_ports.length === 0 ? (
        <Empty>No open ports found.</Empty>
      ) : (
        <Table
          head={["Host", "Port", "Service", "Banner"]}
          rows={result.open_ports.map((p) => [p.host, <span className="text-accent">{p.port}</span>, p.service, p.banner ?? "—"])}
        />
      )}
    </div>
  );
}
