import type { PcapResult } from "../types";
import { bytes, Empty, Partial, Section, Stats, Table } from "./ui";

function Bars({ items, total }: { items: { name: string; packets: number }[]; total: number }) {
  return (
    <div className="space-y-1.5 rounded-xl border border-line bg-panel p-4">
      {items.map((p) => {
        const pct = total ? (p.packets / total) * 100 : 0;
        return (
          <div key={p.name} className="grid grid-cols-[110px_1fr_70px] items-center gap-3 text-[13px]">
            <span className="truncate">{p.name}</span>
            <span className="h-1.5 overflow-hidden rounded-full bg-raised">
              <span className="block h-full rounded-full bg-accent" style={{ width: `${Math.max(pct, 1)}%` }} />
            </span>
            <span className="text-right font-mono text-xs text-muted">{pct.toFixed(1)}%</span>
          </div>
        );
      })}
    </div>
  );
}

function NameList({ title, items, empty }: { title: string; items: { name: string; count: number }[]; empty: string }) {
  return (
    <Section title={title} aside={items.length ? `${items.length} shown` : undefined}>
      {items.length === 0 ? (
        <Empty>{empty}</Empty>
      ) : (
        <Table head={["Name", "Count"]} rows={items.map((d) => [d.name, String(d.count)])} />
      )}
    </Section>
  );
}

export function PcapResults({ result }: { result: PcapResult }) {
  const s = result.summary;
  return (
    <div className="space-y-6">
      <Stats
        items={[
          ["Packets", s.packets.toLocaleString(), "text-accent"],
          ["Data", bytes(s.bytes)],
          ["Duration", `${s.duration_s}s`],
          ["Format", s.format],
          ["Link", s.link_types.join(", ") || "—"],
        ]}
      />
      <Partial show={!s.complete} warning={s.warning} />
      {result.protocols.length > 0 && (
        <Section title="Protocols">
          <Bars items={result.protocols.slice(0, 10)} total={s.packets} />
        </Section>
      )}
      <div className="grid grid-cols-2 gap-6">
        <Section title="Top talkers">
          {result.top_talkers.length === 0 ? (
            <Empty>No IP traffic.</Empty>
          ) : (
            <Table head={["Address", "Packets", "Data"]} rows={result.top_talkers.map((t) => [t.name, t.packets.toLocaleString(), bytes(t.bytes)])} />
          )}
        </Section>
        <Section title="Top service ports">
          {result.top_ports.length === 0 ? (
            <Empty>No TCP or UDP traffic.</Empty>
          ) : (
            <Table head={["Port", "Packets", "Data"]} rows={result.top_ports.map((t) => [t.name, t.packets.toLocaleString(), bytes(t.bytes)])} />
          )}
        </Section>
      </div>
      {result.conversations.length > 0 && (
        <Section title="Conversations">
          <Table
            head={["Between", "And", "Protocol", "Packets", "Data"]}
            rows={result.conversations.map((c) => [c.a, c.b, c.protocol, c.packets.toLocaleString(), bytes(c.bytes)])}
          />
        </Section>
      )}
      <div className="grid grid-cols-2 gap-6">
        <NameList title="DNS lookups" items={result.dns_queries} empty="No DNS queries." />
        <NameList title="TLS websites (SNI)" items={result.tls_servers} empty="No TLS handshakes." />
      </div>
      <NameList title="HTTP requests" items={result.http_requests} empty="No plain HTTP requests." />
    </div>
  );
}
